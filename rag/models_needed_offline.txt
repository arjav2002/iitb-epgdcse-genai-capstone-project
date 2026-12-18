  13.1 Install the Python packages (where the RAG and cve-mcp run):
    pip install -r /rag/requirements.txt

  13.2 Download the two models once and keep them locally
    $env:HF_HOME="D:\Mrunal\ePGD\genai\capstone\rag\models"
    python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('BAAI/all-mpnet-base-v2')"
    python -c "from sentence_transformers import CrossEncoder; CrossEncoder('BAAI/bge-large-en-v1.5')"
	
	
	Edit the rag_v8.py to the model home path . Line 48
	start the MCP