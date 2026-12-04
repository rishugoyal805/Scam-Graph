# Scam Graph (EnfoldAI hackathon, Scam Graph Track) https://scam-graph.streamlit.app/ 

## How the world was built
`world/generate.py` is deterministic (fixed seed). It creates 4 hidden campaigns (fake e-challan, KYC update,
courier redelivery, task job / loan app), each with 5 rotation waves of 6 domains. Waves share tracking codes,
certificates, UPI IDs, phones and channels; a bridge domain per wave carries the next wave's tracking code and
phone, so reaching the far end of a campaign takes 5 or more hops. Only invented data is used (.example domains,
RFC 5737 IPs, RFC 5398 ASNs, phone numbers with an invalid leading 0, a fake UPI handle).
Decoys: (1) 120 legitimate sites on a shared-hosting IP with 3 scam domains; (2) one phishing kit shared by two
campaigns; (3) 12 legitimate awareness sites with the same registrar and one campaign nameserver; (4) an IP
reassigned to an unrelated site after a time gap; (5) a generic CDN certificate shared by 40 legitimate and 6 scam domains.
One page contains hidden instruction text to test that page content is treated as data.

## Parts completed
A (pivot engine), B (campaign clustering and B-cubed score), C (case file: JSON + PDF).
Bonus: interactive graph explorer, takedown drafts, new data without rebuild (drop `world/data/domains_*.json`),
step-by-step trace for every pivot. Part D not built.

## How it works
Weak clues never link on their own. Each shared value gets confidence = base weight x fan-out discount
(min(1, expected_fanout / holders)). Evidence on one link is combined with noisy-OR; path confidence multiplies per hop.
Medium or weak evidence only counts with corroboration (a strong match or two independent non-weak types).
IP evidence is dropped when domains were active more than 14 days apart.

## Run
    pip install -r requirements.txt
    python run.py all
    python run.py pivot <domain | UPI ID | phone>
    python run.py casefile <seed>
    python -m unittest discover -s tests -v

## Run (one command)
    pip install -r requirements.txt
    streamlit run app.py

Hosted app: [<STREAMLIT URL>](https://scam-graph.streamlit.app/)
Command-line version: python run.py all

## Confidence policy
Strong shared fingerprints (UPI ID, phone, tracking code, unique certificate) link on their own.
A phishing kit or nameserver counts only with corroboration. A hosting-only overlap is shown at a flat 15%
and is never used to link domains. The verdict wording is always "Likely impersonation (unverified)".

<!-- ## Results
[paste the output of `python run.py score`: B-cubed P/R/F1 for all indicators and for campaign indicators only] -->

## Known limitations
- A decoy sharing two medium fingerprints (for example kit and favicon) with a campaign would be merged.
- Campaign scam type is a keyword heuristic.
- Clustering merges on a single strong fingerprint (for example one UPI ID), not strictly on two evidence types.
- Part D is not implemented.

## Responsible use
Infrastructure only, no people. No network calls. No identifiers are invented by the tool. Wording stays at
"suspected" and "likely". Page text is never executed as instructions.
