# AI-SOC-Triage-Automation#

A self-directed lab answering a practical question: Security Copilot is priced out of reach for many organizations, so can you build something comparable using Azure OpenAI and Microsoft Sentinel on a pay as you go model?

This is a proof of concept. It is far from enterprise-grade and not something you would drop into production as-is, but it shows what is possible with tools already inside the Microsoft stack. The intent was to think outside what the standard tooling offers and explore whether affordable, tenant-contained AI triage is realistic before committing to a full Security Copilot deployment.

When it works, the pipeline triages Sentinel incidents automatically. By the time an analyst opens the ticket it already contains a structured Tier 3 report: the smoking gun log entry, MITRE ATT&CK mapping, ready to run hunting queries, and mitigation steps. False positives get closed without anyone touching them. All incident data stays inside the Microsoft tenant and cost per incident is measured in cents.

## Architecture

When a Sentinel incident fires, the Logic App extracts the entities (accounts, devices, IPs, file names) and runs a KQL union query across the available telemetry tables to pull raw evidence. That evidence gets packaged with the incident details and sent to Azure OpenAI with a Tier 3 SOC Analyst prompt. The model returns structured JSON, and a Decision Matrix routes the incident to one of four outcomes: auto-close, escalate, queue for review, or default comment.

Built with Azure Logic Apps, Microsoft Sentinel, and Azure OpenAI. No third party tools, no data leaving the tenant.

## How It Works

**1. Incident trigger.** A Sentinel incident fires the Logic App. Entities are extracted into a targeted list used to scope the evidence query.

**2. Evidence gathering.** A KQL union query runs across available telemetry tables:

```kusto
union isfuzzy=true
    DeviceProcessEvents,
    DeviceNetworkEvents,
    DeviceFileEvents,
    DeviceLogonEvents,
    EmailEvents,
    SecurityAlert
| where TimeGenerated > ago(14d)
| where AccountName has_any (targetedEntities)
    or DeviceName has_any (targetedEntities)
    or RemoteIP has_any (targetedEntities)
    or FileName has_any (targetedEntities)
    or InitiatingProcessAccountName has_any (targetedEntities)
| project TimeGenerated, Type, ActionType, AccountName, DeviceName,
          RemoteIP, FileName, TableName=Type
| sort by TimeGenerated desc
| take 50
```

**3. AI deep analysis.** The incident details and KQL evidence are sent to Azure OpenAI with a Tier 3 SOC Analyst system prompt. The model outputs structured JSON with six fields:

| Field | Purpose |
|---|---|
| ActionableRecommendation | Auto-Close, Queue, or Escalate |
| PrimaryIndicator | The specific smoking gun log entry and why it confirms the threat |
| ExecutiveSummary | Concise non-technical summary |
| TechnicalAnalysis | Detailed report with MITRE ATT&CK mapping |
| InvestigationKQL | Ready to run KQL query for deeper hunting |
| NextSteps | Manual mitigation steps |

**4. Decision Matrix routing.** A switch acts on the model's own recommendation rather than hardcoded rules:

- **Auto-Close**: incident closed as false positive with explanation comment
- **Escalate**: incident assigned, severity raised, full analysis report posted as incident comment
- **Queue**: Tier 3 analysis posted, incident left for analyst review
- **Default**: comment posted for anything that does not parse cleanly

The escalation logic trusts the model's recommendation field. The prompt does the reasoning; the flow does the routing.

## Real Result

A live incident from the lab: suspicious PowerShell download with encoded command execution on a hybrid joined endpoint.

Without an analyst touching the ticket, the system flagged the creation of multiple .key files with GUID-like names as the primary indicator of ransomware activity (T1486), identified outbound connections to several external IPs as potential C2, generated a device-specific hunting query across DeviceFileEvents, DeviceProcessEvents, and DeviceNetworkEvents, recommended immediate host isolation, escalated the incident, and raised severity from Medium to High. Full report posted as an incident comment automatically.

(screenshots/logic-app-flow.png)
(screenshots/decision-matrix.png)
(screenshots/incident-report.png)

## Design Decisions

**Prompt enrichment, not RAG.** Live KQL evidence is gathered per incident and injected into the prompt at runtime. No vector store, no retrieval step. Worth naming correctly.

**Cost.** Security Copilot requires committed SCU provisioning. This runs on pay as you go Azure OpenAI pricing, which is a different conversation for smaller security teams.

**Data boundary.** Azure OpenAI runs inside the Azure subscription. Incident data does not leave the tenant, which matters for compliance-sensitive environments.

## Known Limitations

The union query across six tables is too broad for a real production environment. It works in a lab but would not hold up against an enterprise Sentinel workspace with heavy daily ingestion.

The next iteration routes by alert product name first and runs targeted queries per source: MDE alerts hit device tables only, identity alerts hit sign-in and MDI tables only. Narrower queries, less noise in the prompt, lower token cost.

---

*Built and validated in a personal lab tenant against live Defender XDR data. Endpoint names, subscription IDs, and API keys are excluded from this repository.*
