## Threat Brief Reputation

Answers the standard reputation commands (`!ip`, `!domain`, `!url`, `!file`, `!email`, `!cve`) and the automatic enrichment with the Threat Brief view of the indicator: action, score, context, campaigns, actors and source articles.

- The lookup is local: it reads the indicators that the **Threat Brief Feed** imported into the Threat Intel Management. No searched value is sent to tlpclear.fr.
- Score: `block` = Bad, `hunt` = Suspicious, `info` and unknown = None.
- Needs an enabled Threat Brief Feed instance. No API key.
