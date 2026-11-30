Export these :
$env:OPENROUTER_API_KEY="your_key"

then start the rag_mcp.py


test:
python -X utf8 -c "import asyncio,sys; sys.path.insert(0,r'tests'); from mcp_test_kit import call_tool,text_of; r=asyncio.run(call_tool(8004,'search_knowledge',{'query':'How do we patch critical vulnerabilities?','limit':5})); print(text_of(r))"