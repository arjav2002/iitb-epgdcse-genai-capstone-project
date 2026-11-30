$env:OPENROUTER_API_KEY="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"
$env:RAG_MQ_MODEL="openai/gpt-5-mini"
$env:RAG_MQ_N=3




test:
python -X utf8 -c "import asyncio,sys; sys.path.insert(0,r'tests'); from mcp_test_kit import call_tool,text_of; r=asyncio.run(call_tool(8004,'search_knowledge',{'query':'How do we patch critical vulnerabilities?','limit':5})); print(text_of(r))"