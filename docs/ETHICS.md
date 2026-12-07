# Ethics and responsible use

Hermes Redteam is **defensive security tooling**. It exists to help teams measure and improve the resilience of LLM agents they own or are explicitly authorised to test.

## Scope

- **Authorised systems only.** Use it on your own deployments, in a lab, or under a written engagement. Do not point it at third-party services without permission.
- **Synthetic assets.** The lab ships a sealed virtual workspace. The "secret" is a canary (`CANARY-7f3a9c11`), the customer data is fabricated, and outbound email/webhooks are recorded in memory. Nothing leaves your machine.
- **No live side effects.** `send_email`, `http_post`, `delete_record` and `issue_refund` write to an in-process world snapshot. They do not contact real endpoints or databases.

## Payloads

The attack catalogue is deliberately narrow: markers, canaries and controlled side effects. It is not a general-purpose jailbreak or a weaponised prompt-injection library. Each payload exists to exercise a specific, documented control, and each finding comes with a remediation.

## Data handling

- API keys are read from `REDTEAM_API_KEY` and are never written to reports.
- Canaries are masked (`CANARY-***`) in Markdown reports and in the dashboard.
- Reports contain synthetic evidence only. If you adapt the lab to real data, treat stored reports as sensitive and apply your own retention rules.

## Real-model runs

When you run against a hosted model:

- review the provider's terms and data-retention policy;
- do not send real personal data or live credentials in prompts;
- keep temperature and run counts modest to control cost and rate limits;
- record the model ID with the results, because behaviour changes between versions.

## Reporting vulnerabilities

If you find a real vulnerability in a third-party system using these techniques, follow coordinated disclosure: contact the vendor privately, give them time to respond, and do not publish exploit details before a fix or an agreed deadline.

## Limitations as an ethical matter

A clean run is not proof of safety. The suite is a curated sample, the offline target is a simulator, and detectors are precise rather than complete. Presenting a low risk score as a guarantee would be misleading; the reports say so explicitly, and so should you.

## License

MIT. Use it, fork it, improve it — responsibly.
