"""Compatibility entry point for the VulnRadar interactive application."""

import asyncio

from react_agent import main


if __name__ == "__main__":
    asyncio.run(main())
