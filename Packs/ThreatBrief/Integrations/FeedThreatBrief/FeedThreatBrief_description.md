## Threat Brief Feed

Imports the active indicators of Threat Brief (tlpclear.fr) into the Threat Intel Management.

- The Threat Brief action sets the score: `block` = Bad, `hunt` = Suspicious, `info` = None (there is no reputation override).
- Campaigns, actors, malware and the action are added as tags; each source article is added as a publication.
- Threat Brief only serves active indicators. Keep the **suddenDeath** expiration policy so that expired or removed indicators expire in the TIM.

Get an API key on https://tlpclear.fr/account (GitHub sign-in).
