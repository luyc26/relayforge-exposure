import asyncio
import os
import sys
from pathlib import Path

from band import Agent, Emit, configure_logging
from band.adapters import OpencodeAdapter, OpencodeAdapterConfig


async def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: python agent.py <seat-key>")

    seat = sys.argv[1]
    project = Path(__file__).resolve().parents[1]
    result = Path(os.environ["DF_RESULT"]).resolve()
    mandate = (project / "mandates" / f"{seat}.md").read_text(encoding="utf-8")
    model = os.environ.get("DF_MODEL", "deepseek-v4.1-flash-free")

    configure_logging()
    adapter = OpencodeAdapter(
        config=OpencodeAdapterConfig(
            base_url=os.environ.get("OPENCODE_BASE_URL", "http://127.0.0.1:4096"),
            provider_id="opencode",
            model_id=model,
            directory=str(result),
            custom_section=mandate,
            include_base_instructions=True,
            approval_mode="auto_accept",
            question_mode="auto_reject",
            turn_timeout_s=float(os.environ.get("DF_TURN_TIMEOUT", "3600")),
        ),
        emit={Emit.TOOL_CALLS, Emit.TASK_EVENTS, Emit.USAGE},
    )
    agent = Agent.from_config(seat, adapter=adapter)
    await agent.run()


if __name__ == "__main__":
    asyncio.run(main())
