"""
Retrieval-augmented generation (RAG) over the knowledge/ folder:
OWASP Cheat Sheets (Markdown) and NIST CSF 2.0 (PDF).

The first run splits every document into chunks, embeds them with OpenAI's
text-embedding-3-small and caches the result in data/kb_index.json. Later runs
reuse the cache unless the documents change.

    python -m backend.rag "how to prevent SQL injection"     # try a search
"""
import glob, hashlib, json, math, os, re, sys
from dotenv import load_dotenv
from langchain_openai import OpenAIEmbeddings

load_dotenv()
KB_DIR = "knowledge"
INDEX = "data/kb_index.json"
CHUNK_CHARS = 1500
_emb = None
_index = None


def _embedder():
    global _emb
    if _emb is None:
        _emb = OpenAIEmbeddings(model="text-embedding-3-small")
    return _emb


def _files():
    return sorted(glob.glob(os.path.join(KB_DIR, "*.md")) + glob.glob(os.path.join(KB_DIR, "*.pdf")))


def _fingerprint(files):
    h = hashlib.sha256()
    for f in files:
        h.update(f"{os.path.basename(f)}:{os.path.getsize(f)}".encode())
    return h.hexdigest()


def source_info(path):
    """Readable title and a public link for a knowledge file."""
    name = os.path.splitext(os.path.basename(path))[0]
    if name.lower().startswith("nist"):
        return "NIST Cybersecurity Framework 2.0", "https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf"
    title = "OWASP " + name.replace("_", " ")
    return title, f"https://cheatsheetseries.owasp.org/cheatsheets/{name}.html"


def _chunk_markdown(path):
    chunks, section, buf = [], "Introduction", ""
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = re.match(r"^(#{1,3})\s+(.*)", line)
            if m:
                if buf.strip():
                    chunks.append((section, buf.strip()))
                section, buf = m.group(2).strip(), ""
                continue
            buf += line
            if len(buf) >= CHUNK_CHARS:
                chunks.append((section, buf.strip()))
                buf = ""
    if buf.strip():
        chunks.append((section, buf.strip()))
    return chunks


def _chunk_pdf(path):
    try:
        from pypdf import PdfReader
    except ImportError:
        print(f"  Skipping {os.path.basename(path)}: run `pip install pypdf` to read PDFs")
        return []
    chunks = []
    for n, page in enumerate(PdfReader(path).pages, start=1):
        text = re.sub(r"\s+", " ", page.extract_text() or "").strip()
        for i in range(0, len(text), CHUNK_CHARS):
            if text[i:i + CHUNK_CHARS].strip():
                chunks.append((f"page {n}", text[i:i + CHUNK_CHARS]))
    return chunks


def build_index():
    files = _files()
    if not files:
        return {"fingerprint": "", "chunks": []}
    print(f"Building knowledge index from {len(files)} documents...")
    chunks = []
    for path in files:
        parts = _chunk_pdf(path) if path.lower().endswith(".pdf") else _chunk_markdown(path)
        title, url = source_info(path)
        for section, text in parts:
            if len(text) >= 80:   # skip tiny fragments such as lone links
                chunks.append({"source": title, "url": url, "section": section, "text": text})
        print(f"  {os.path.basename(path)}: {len(parts)} chunks")
    vectors = []
    texts = [f"{c['source']} - {c['section']}\n{c['text']}" for c in chunks]
    for i in range(0, len(texts), 100):
        vectors += _embedder().embed_documents(texts[i:i + 100])
    for c, v in zip(chunks, vectors):
        c["vector"] = v
    index = {"fingerprint": _fingerprint(files), "chunks": chunks}
    os.makedirs("data", exist_ok=True)
    with open(INDEX, "w", encoding="utf-8") as f:
        json.dump(index, f)
    print(f"Saved {len(chunks)} chunks to {INDEX}")
    return index


def _load():
    global _index
    if _index is None:
        files = _files()
        if os.path.exists(INDEX):
            with open(INDEX, encoding="utf-8") as f:
                cached = json.load(f)
            if cached.get("fingerprint") == _fingerprint(files):
                _index = cached
        if _index is None:
            _index = build_index()
    return _index


def _cosine(a, b):
    dot = sum(x * y for x, y in zip(a, b))
    return dot / (math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b)) or 1)


def search(query, k=2, source_filter=None):
    """Top-k passages for a query. source_filter: only sources whose title contains this text."""
    chunks = [c for c in _load()["chunks"]
              if not source_filter or source_filter.lower() in c["source"].lower()]
    if not chunks:
        return []
    qv = _embedder().embed_query(query)
    scored = sorted(chunks, key=lambda c: _cosine(qv, c["vector"]), reverse=True)[:k]
    return [{k2: c[k2] for k2 in ("source", "url", "section", "text")} for c in scored]


if __name__ == "__main__":
    q = " ".join(sys.argv[1:]) or "how to prevent SQL injection"
    for r in search(q, k=3):
        print(f"\n[{r['source']} - {r['section']}]\n{r['text'][:400]}...")
