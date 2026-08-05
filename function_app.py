from __future__ import annotations

import json
import logging
import os

import azure.functions as func

from discord_bot import handle_application_command, verify_discord_signature
from service import run_due_monitors
from storage import SubscriptionStore


app = func.FunctionApp()


def _json_response(payload: dict, status_code: int = 200) -> func.HttpResponse:
    return func.HttpResponse(
        json.dumps(payload),
        status_code=status_code,
        mimetype="application/json",
    )


@app.route(route="interactions", methods=["POST"], auth_level=func.AuthLevel.ANONYMOUS)
async def interactions(req: func.HttpRequest) -> func.HttpResponse:
    body = req.get_body()
    if not verify_discord_signature(
        os.environ.get("DISCORD_PUBLIC_KEY", ""),
        req.headers.get("X-Signature-Ed25519"),
        req.headers.get("X-Signature-Timestamp"),
        body,
    ):
        return _json_response({"error": "invalid request signature"}, 401)

    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return _json_response({"error": "invalid JSON"}, 400)

    if payload.get("type") == 1:
        return _json_response({"type": 1})
    if payload.get("type") != 2:
        return _json_response({"error": "unsupported interaction"}, 400)

    try:
        async with SubscriptionStore(
            os.environ["AzureWebJobsStorage"],
            os.environ.get("STATE_CONTAINER", "website-monitor"),
        ) as store:
            response = await handle_application_command(payload, store)
        return _json_response(response)
    except Exception:
        logging.exception("Discord command failed")
        return _json_response(
            {
                "type": 4,
                "data": {
                    "content": "The monitor hit an internal error. Please try again.",
                },
            }
        )


@app.timer_trigger(
    schedule="%MONITOR_SCHEDULE%",
    arg_name="timer",
    run_on_startup=False,
    use_monitor=True,
)
async def monitor_websites(timer: func.TimerRequest) -> None:
    if timer.past_due:
        logging.warning("Website monitor timer invocation is running late")
    await run_due_monitors()
