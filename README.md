# DataLens MCP Server

This is a **Model Context Protocol (MCP)** server built with Python and `fastmcp`. It provides compliance tools for the DataLens application, such as PII graph queries, risk calculations, and DPIA validation.

## Prerequisites

- Python 3.10+
- Neo4j Database running locally (default: `bolt://localhost:7687`)

## Setup

1. **Navigate to the directory:**
   ```powershell
   cd c:\Users\Ankit\Desktop\DPDP\datalens-mcp
   ```

2. **Create a Virtual Environment (Optional but Recommended):**
   ```powershell
   python -m venv venv
   .\venv\Scripts\activate
   ```

3. **Install Dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```

4. **Configure Environment:**
   Ensure you have a `.env` file with your Neo4j credentials:
   ```env
   NEO4J_URI=bolt://localhost:7687
   NEO4J_USER=neo4j
   NEO4J_PASSWORD=your_password
   ```

## Running the Server

### Option 1: Development Mode (MCP Inspector)
Use the `fastmcp` CLI to run the server with a visual inspector for testing tools.
```powershell
fastmcp dev server.py
```
This will open a dashboard in your browser where you can manually test tools like `calculate_risk_score` or `query_graph_by_pii_type`.

### Option 2: Standard IO Mode (Integration)
To run the server for integration with an MCP Client (like Claude Desktop or another app):
```powershell
python server.py
```
*Note: This mode listens on Stdio and will appear to "hang" as it waits for JSON-RPC messages.*
