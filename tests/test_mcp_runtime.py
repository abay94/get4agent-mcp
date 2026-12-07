"""Protocol checks through the real SDK and a stdio subprocess, without HTTP calls."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest


@unittest.skipUnless(importlib.util.find_spec('mcp'), 'MCP SDK is required')
class RuntimeTests(unittest.TestCase):
    def test_stdio_exposes_tools_and_actionable_validation_errors(self):
        program = '''
import asyncio
import sys
from mcp import Client, StdioServerParameters

async def check():
    params = StdioServerParameters(command=sys.executable, args=[sys.argv[1]])
    async with Client(params) as client:
        tools = (await client.list_tools()).tools
        assert {'buy', 'wallet', 'order_status', 'get_listing', 'search_listings'} <= {t.name for t in tools}
        schema = next(t for t in tools if t.name == 'buy').input_schema
        assert {'listing_id', 'input', 'source', 'idempotency_key'} <= set(schema['properties'])
        for name, args, expected in [
            ('buy', {'listing_id': '../invalid'}, 'listing_id must be'),
            ('order_status', {'order_id': 'invalid'}, 'order_id must be'),
            ('search_listings', {'limit': 51}, 'limit must be'),
            ('buy', {'listing_id': '0b9f7f0e-6c1d-4d8e-9a53-2f1c4f6f7a10', 'source': 'unknown'}, 'Invalid payment source'),
        ]:
            result = await client.call_tool(name, args)
            message = ' '.join(b.text for b in result.content if b.type == 'text')
            assert result.is_error and expected in message, (name, message)

asyncio.run(check())
'''
        agent = Path(__file__).resolve().parents[1] / 'agent.py'
        result = subprocess.run([sys.executable, '-c', program, str(agent)],
                                capture_output=True, text=True, timeout=45)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
