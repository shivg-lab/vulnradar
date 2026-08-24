from pathlib import Path

import chromadb


BASE_DIR = Path(__file__).resolve().parent

# 1. Open a read connection to your active database folder
db = chromadb.PersistentClient(path=str(BASE_DIR / "cisa_db"))

# 2. Access your specific database card catalog
collection = db.get_collection("cisa_feed")

# 3. Pull out the very first entry inside the database
raw_data = collection.peek(limit=1)

print("\n================== RAW CHROMADB INSPECTION ==================")
print(f"\n[0. COLLECTION RECORD COUNT]: {collection.count()}")

# 4. Print the raw human text string saved by the loop
print("\n[1. HUMAN TEXT STREAM]:")
print(raw_data['documents'][0])

# 5. Print the target tracking key dictionary
print("\n[2. METADATA DICTIONARY TAGS]:")
print(raw_data['metadatas'][0])

# 6. Print the mathematical embedding vector list
raw_vector = raw_data['embeddings'][0]
print("\n[3. MATHEMATICAL EMBEDDING VECTOR]:")
print(f"- Total Dimensions/Numbers for this entry: {len(raw_vector)}")
print(f"- First 5 numbers (The Coordinate): {raw_vector[:5]} ... [truncated]")
print("=============================================================")
