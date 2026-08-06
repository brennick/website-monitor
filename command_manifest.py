COMMANDS = [
    {
        "name": "website_watch",
        "description": "Watch a public website and post every detected change in this channel",
        "type": 1,
        "integration_types": [0],
        "contexts": [0],
        "options": [
            {
                "name": "url",
                "description": "Website URL (https:// is assumed if omitted)",
                "type": 3,
                "required": True,
                "max_length": 1900,
            },
            {
                "name": "interval",
                "description": "How often to check; defaults to 1 minute",
                "type": 4,
                "required": False,
                "choices": [
                    {"name": "1 minute", "value": 1},
                    {"name": "5 minutes", "value": 5},
                    {"name": "15 minutes", "value": 15},
                    {"name": "30 minutes", "value": 30},
                    {"name": "1 hour", "value": 60},
                ],
            },
        ],
    },
    {
        "name": "website_watch_status",
        "description": "Show every configured website watch and its Discord channel",
        "type": 1,
        "integration_types": [0],
        "contexts": [0],
    },
    {
        "name": "website_unwatch",
        "description": "Stop watching one website in this channel",
        "type": 1,
        "integration_types": [0],
        "contexts": [0],
        "options": [
            {
                "name": "url",
                "description": "The exact website URL to stop watching",
                "type": 3,
                "required": True,
                "max_length": 1900,
            },
        ],
    },
    {
        "name": "website_unwatch_all",
        "description": "Stop every website watch in this channel (Manage Channels required)",
        "type": 1,
        "integration_types": [0],
        "contexts": [0],
    },
    {
        "name": "website_contract_alerts",
        "description": "Ping the channel when a new contract address appears (Manage Channels required)",
        "type": 1,
        "integration_types": [0],
        "contexts": [0],
        "options": [
            {
                "name": "url",
                "description": "The exact website URL already watched in this channel",
                "type": 3,
                "required": True,
                "max_length": 1900,
            },
            {
                "name": "enabled",
                "description": "Turn contract address alerts on or off for this website",
                "type": 5,
                "required": True,
            },
            {
                "name": "mention",
                "description": "Who to ping on a new address; defaults to @everyone",
                "type": 3,
                "required": False,
                "choices": [
                    {"name": "@everyone", "value": "everyone"},
                    {"name": "@here", "value": "here"},
                    {"name": "No ping", "value": "none"},
                ],
            },
        ],
    },
]
