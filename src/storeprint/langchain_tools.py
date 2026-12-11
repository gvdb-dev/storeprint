"""The same tools for LangChain. Install storeprint with its [langchain] extra, then call ``get_tools()``."""
from __future__ import annotations

import asyncio
import functools
from concurrent.futures import ThreadPoolExecutor
from typing import List, Optional

from langchain_core.tools import StructuredTool, ToolException

from .agent_tools import StoreprintError, StoreTools


def _tool(fn) -> StructuredTool:
    @functools.wraps(fn)
    async def call(*args, **kwargs):
        try:
            return await fn(*args, **kwargs)
        except StoreprintError as e:
            raise ToolException(str(e)) from None

    def call_sync(*args, **kwargs):
        # In a thread of its own, so it also works where an event loop is already running, such as a notebook.
        with ThreadPoolExecutor(1) as pool:
            return pool.submit(lambda: asyncio.run(call(*args, **kwargs))).result()

    return StructuredTool.from_function(call_sync, coroutine=call, name=fn.__name__, description=fn.__doc__,
                                        args_schema=StructuredTool.from_function(coroutine=call).args_schema,
                                        handle_tool_error=True)


def get_tools(tools: Optional[StoreTools] = None) -> List[StructuredTool]:
    """Both tools, ready for an agent."""
    return [_tool(fn) for fn in (tools or StoreTools()).all()]
