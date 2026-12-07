// Generated from build/steps.json by build/record.mjs. Do not edit by hand.
window.DEMO = {
 "recorded": "2026-12-07",
 "steps": [
  {
   "id": "intro",
   "kind": "card",
   "title": "AWS confused-deputy lab: walkthrough",
   "caption": "How an AI agent with an AWS role gets tricked into using the wrong customer's authority, and what stops it.",
   "bullets": [
    "A small lab with a vendor, a victim customer and an attacker customer. Every company, account number and ID is a fictional sample.",
    "AWS is modelled by a policy evaluator written for this lab. This is a model of AWS, not AWS, and nothing here touches a real account.",
    "Built with Claude Code, reviewed by Andrew Goldstein."
   ],
   "narration": "How does an AI agent with an AWS role get tricked into using the wrong customer's authority? This lab shows it, and shows what stops it. It is a model of AWS, not AWS itself, and every name here is a made up sample."
  },
  {
   "id": "trust",
   "kind": "shot",
   "title": "1. The weak setup: trust the whole vendor account",
   "caption": "The victim, Alder Bakery, lets the vendor's whole account assume its role, with no condition.",
   "detail": "This is the vulnerable trust policy for Alder's role, taken from the policies folder. Any caller in the vendor's account passes it.",
   "narration": "A software vendor, Report Bot, reads each customer's books using a role the customer creates. Here is the victim's trust policy. It trusts the vendor's whole account, with no condition at all."
  },
  {
   "id": "leak",
   "kind": "shot",
   "title": "2. The attacker registers the victim's role",
   "caption": "Birch Freight, another customer, registers Alder's role as its own. The vendor's agent reads Alder's books. LEAKED.",
   "detail": "This is the log of the model, one line per call. The first call assumes Alder's role and the second reads Alder's ledger.",
   "narration": "Birch Freight is another customer. It registers Alder's role as if it were its own. The vendor's agent assumes that role and reads Alder's ledger. The log shows both calls succeeding. The data leaked."
  },
  {
   "id": "fix",
   "kind": "shot",
   "title": "3. The fix: an external ID and a tenant tag",
   "caption": "The fixed trust policy requires a per-customer external ID and a session tag that names the tenant.",
   "detail": "Either condition alone stops this attack, and the tests check that. An external ID is not a secret, so the tag is the stronger control.",
   "narration": "The fix adds two conditions. The caller must present this customer's own external ID, and its session must be tagged with this customer's name. Either one alone stops this attack."
  },
  {
   "id": "blocked",
   "kind": "shot",
   "title": "4. Same attack, now refused",
   "caption": "The same registration attempt now ends in AccessDenied at the second call. The refusal is logged.",
   "detail": "A denied AssumeRole into one customer's role with another customer's external ID is the signal a detection rule would watch for.",
   "narration": "Now the same attack again. The agent starts a session tagged with the attacker's name, then tries Alder's role, and is refused. That refused call in the log is the signal a detection rule would watch for."
  },
  {
   "id": "table",
   "kind": "shot",
   "title": "5. Five attacks, three normal flows, both setups",
   "caption": "Every attack leaks in the vulnerable setup and is blocked in the fixed one. The normal flows work in both.",
   "detail": "The table is the real output of python -m lab. The five attacks are a prompt injection, a registered victim role, a cross-tenant report, a leaked external ID and a cross-service Bedrock call.",
   "narration": "This is the whole lab in one run. Five attacks, including a prompt injection and a cross service call. All five leak in the vulnerable setup and all five are blocked in the fixed one. The three normal flows work in both, so the fix does not break real use."
  },
  {
   "id": "evidence",
   "kind": "card",
   "title": "What backs this up",
   "caption": "The checks behind the demo.",
   "bullets": [
    "80 automated tests pass. They were run while making this recording.",
    "Ablation tests remove one control at a time. For the registered-role attack, the external ID alone stops it, and the tenant tag alone stops it. The leaked external ID attack succeeds without the tag.",
    "Every call, allowed or denied, lands in a log in the model."
   ],
   "narration": "The automated tests pass. Ablation tests remove one control at a time, so you can see which control stops which attack. For example, the leaked external ID attack works again once the tenant tag is removed."
  },
  {
   "id": "limits",
   "kind": "card",
   "title": "Known limits",
   "caption": "What this does not do.",
   "bullets": [
    "This is a model of AWS, not AWS. The evaluator was written from the public IAM docs and has not been checked against a real account.",
    "The agent is a short script that is built to be fooled. It shows what happens when a model is fooled, not how often.",
    "It models only the rules these attacks need. An unsupported rule stops the run instead of guessing.",
    "Built with Claude Code, reviewed by Andrew Goldstein."
   ],
   "narration": "The limits. This is a model of AWS, not AWS, and it has not been checked against a real account. The agent is a script built to be fooled. It covers only the rules these attacks need."
  }
 ]
};
