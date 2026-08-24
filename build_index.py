import json
import os
import shutil
from pathlib import Path

# The embedding model is expected to be installed during setup, not downloaded at runtime.
os.environ.setdefault("HF_HUB_OFFLINE", "1")
os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")

import chromadb
from llama_index.core import Document, StorageContext, VectorStoreIndex
from llama_index.embeddings.huggingface import HuggingFaceEmbedding
from llama_index.vector_stores.chroma import ChromaVectorStore


BASE_DIR = Path(__file__).resolve().parent
CATALOG_PATH = BASE_DIR / "known_exploited_vulnerabilities.json"
DB_PATH = BASE_DIR / "cisa_db"
COLLECTION_NAME = "cisa_feed"


def build_index() -> int:
    """Replace the CISA collection with one clean, consistently shaped index."""
    with CATALOG_PATH.open(encoding="utf-8") as catalog_file:
        raw_data = json.load(catalog_file)

    documents = []
    for item in raw_data.get("vulnerabilities", []):
        cve_id = str(item.get("cveID", "")).strip().upper()
        if not cve_id:
            continue

        text = (
            f"IDENTIFIER: {cve_id} | "
            f"Vendor: {item.get('vendorProject')} | "
            f"Product: {item.get('product')} | "
            f"Vulnerability: {item.get('vulnerabilityName')} | "
            f"Description: {item.get('shortDescription')}"
        )
        documents.append(
            Document(
                id_=cve_id,
                text=text,
                metadata={
                    "cve_id": cve_id,
                    "vendor": str(item.get("vendorProject", "")),
                    "product": str(item.get("product", "")),
                },
            )
        )

    # This script is the explicit destructive rebuild path. Replacing the generated
    # directory also removes orphaned HNSW files that collection deletion leaves behind.
    if DB_PATH.exists():
        shutil.rmtree(DB_PATH)
    DB_PATH.mkdir(parents=True)

    client = chromadb.PersistentClient(path=str(DB_PATH))
    collection = client.create_collection(COLLECTION_NAME)
    vector_store = ChromaVectorStore(chroma_collection=collection)
    storage_context = StorageContext.from_defaults(vector_store=vector_store)
    embed_model = HuggingFaceEmbedding(model_name="BAAI/bge-small-en-v1.5")
    VectorStoreIndex.from_documents(
        documents,
        storage_context=storage_context,
        embed_model=embed_model,
        show_progress=True,
    )

    return collection.count()


if __name__ == "__main__":
    print("[*] Rebuilding the local CISA KEV vector index...")
    count = build_index()
    print(f"[*] Index ready with {count} records.")
