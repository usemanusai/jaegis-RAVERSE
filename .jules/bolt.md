## 2025-10-25 - Fix execute_query returning None in DatabaseManager
**Learning:** `DatabaseManager.execute_query` was implemented without a return value, causing silent failures/cache misses in components depending on it like `MultiLevelCache` (L3 postgres caching) and `SemanticSearchEngine`. A method executing arbitrary queries needs to handle fetching and returning results when applicable (e.g. SELECT, RETURNING).
**Action:** When working on generic database execution methods, make sure to consider if the method needs to fetch and return data. Ensure methods like `execute_query` handle cursor descriptions to return `fetchall()` data appropriately, ideally using `RealDictCursor` for dictionary mapping to avoid unpacking issues in downstream consumers.
## 2025-10-25 - N+1 Query in Vector Embeddings Insert
**Learning:** Inserting multiple embeddings via a loop with individual INSERT RETURNING statements caused an N+1 query problem, slowing down batch processing.
**Action:** Use `psycopg2.extras.execute_values` to send a single multi-row INSERT statement for batched database operations.
## 2025-02-23 - Batch Inserts Require Exact Type Casting with psycopg2
**Learning:** When using `psycopg2.extras.execute_values` to fix an N+1 query loop and insert records containing JSON dictionaries, simply passing a Python dictionary fails due to type mapping issues in the driver. It requires explicit serialization via `json.dumps()` *and* a strict cast suffix (e.g., `%s::jsonb`) in the `template` argument.
**Action:** Always serialize dicts into strings manually and enforce SQL type casting inside the `execute_values` template parameter when bulk inserting JSONB data to PostgreSQL in Python.

## 2025-02-23 - Elftools Package Name Resolution
**Learning:** The popular python library for parsing ELF files is called `pyelftools` on PyPI, not `elftools`. Trying to `pip install elftools` causes a distribution not found error.
**Action:** When dependencies require ELF binary analysis capabilities, always install `pyelftools`.
