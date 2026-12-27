# Tripwire

An AI agent that investigates suspicious messages, emails and links the way a
security analyst would, then explains the verdict in plain language.

Built for ForgeHacks December 2026 (track: AI + Cybersecurity).

> Work in progress. Started during the hackathon period (Dec 20-27, 2026).

## AI assistance disclosure

This project is built by Muhammad Hammad with the help of an AI coding
assistant (Kiro), as allowed by the ForgeHacks rules.

## Privacy

Tripwire sends the text and images you submit to Google's Gemini API to analyze them.
Do not submit content you are not comfortable sharing with a third party, and remove
personal details first. Free-tier API data terms can differ from paid ones; check
Google's current terms for the key you deploy with.

Tripwire does not store submitted content. Response caching exists only for development
and benchmark reruns, is off by default (`TRIPWIRE_CACHE=1` enables it), expires entries,
and never stores answers from fallback models.
