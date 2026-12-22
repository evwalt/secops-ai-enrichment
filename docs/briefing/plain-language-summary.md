# AI alert helper: plain-language summary

## What the tool does

Our security team gets alerts when someone may have looked at a taxpayer record without a work reason. Reviewing each alert takes time, because an analyst has to gather background first. The AI alert helper collects that background and writes a short suggestion: how urgent the alert looks and what to check next. The goal is to save analyst time so that real problems receive attention sooner.

## Limits on the AI alert helper

- **Analysts make the decisions.** A trained analyst reviews each AI suggestion and decides what happens.
- **Serious alerts retain their priority.** The AI cannot lower a high-priority alert below the rule's rating. Only an analyst can lower the priority, and the analyst must record the reason.
- **Taxpayer data stays out of model requests.** Names, tax identifiers, addresses, and account numbers are removed before anything goes to the AI model, and a second check stops the request if any are found. The model runs only in a location the Agency has approved.
- **The AI cannot act on systems.** The helper cannot change records, lock accounts, or contact anyone.
- **Existing investigation procedures still apply.** An alert about a person's conduct follows the Agency's normal personnel and investigation steps, and an AI suggestion is not evidence on its own.

## How to use an AI suggestion

1. **Treat suggestions as drafts.** The AI can sound confident even when a recommendation is wrong.
2. **Check the facts.** The alert shows the original details next to the suggestion. If they disagree, trust the facts.
3. **Make your own call.** Accept, change, or reject the suggestion, and give a short reason for any change or rejection.
4. **Treat odd text with care.** Some alerts contain text written by the person being investigated. Flag any suggestion that seems to follow instructions hidden in that text.
5. **Keep taxpayer data out of the tool's free-text boxes.** Do not paste identifiers into notes.

## When to report a problem

Report any of these problems right away:

- a suggestion that contradicts the alert's facts,
- a lower priority than the rule gave a serious alert,
- taxpayer names, numbers, or addresses anywhere in the AI output,
- odd or off-topic wording that seems to come from the alert text,
- the tool acting in any way other than suggesting.

Who to contact:

| Situation | Contact |
| --- | --- |
| A suggestion looks wrong or odd | Your SOC lead, [phone and email to be added by the Agency] |
| You may have seen taxpayer data exposed | Information Security Officer, [phone and email to be added by the Agency] |
| You are worried about how the tool is used | Privacy officer, [phone and email to be added by the Agency] |

Report any concerns, even when you are unsure. A report costs a few minutes, and a missed problem costs much more. If the AI path is turned off for any reason, the team keeps working from the rule-based alerts, and no detections are lost.

## Why these rules

The rules follow the Agency's AI security standard, IRS Publication 1075 for federal tax information, and California's state policy for generative AI. The full standard is in `docs/standard/ai-security-standard.md`.
