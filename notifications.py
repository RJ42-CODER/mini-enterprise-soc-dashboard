import os
import requests

SLACK_WEBHOOK_URL = os.getenv("SLACK_WEBHOOK_URL", "")

def send_slack_containment_alert(attacker_ip, attack_type, mitre_id, status="CONTAINED", confidence="100% (Decoy Verified)"):
    webhook_url = os.getenv("SLACK_WEBHOOK_URL") or SLACK_WEBHOOK_URL
    if not webhook_url:
        print("[!] SLACK_WEBHOOK_URL not configured. Skipping alert.")
        return

    color = "#E01E5A" if status == "CONTAINED" else "#ECB22E"
    payload = {
        "text": f"🚨 *CRITICAL SECURITY ALERT*: {attack_type} ({mitre_id})",
        "attachments": [
            {
                "color": color,
                "blocks": [
                    {
                        "type": "header",
                        "text": {
                            "type": "plain_text",
                            "text": "🚨 Host Defense: Autonomous Containment Triggered",
                            "emoji": True
                        }
                    },
                    {
                        "type": "section",
                        "fields": [
                            {"type": "mrkdwn", "text": f"*Attacker IP:*\n`{attacker_ip}`"},
                            {"type": "mrkdwn", "text": f"*Action Enforced:*\n`nftables drop ({status})`"},
                            {"type": "mrkdwn", "text": f"*Technique:*\n`{mitre_id} - {attack_type}`"},
                            {"type": "mrkdwn", "text": f"*Confidence:*\n`{confidence}`"}
                        ]
                    },
                    {
                        "type": "context",
                        "elements": [
                            {"type": "mrkdwn", "text": "*Engine:* Aegis-SOC Autonomous Response Pipeline"}
                        ]
                    }
                ]
            }
        ]
    }
    try:
        resp = requests.post(webhook_url, json=payload, timeout=3)
        if resp.status_code != 200:
            print(f"[-] Slack returned status code {resp.status_code}: {resp.text}")
    except Exception as e:
        print(f"[-] Failed to deliver Slack webhook: {e}")

