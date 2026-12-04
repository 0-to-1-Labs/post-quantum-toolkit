# 6. Questions to ask your vendors

Other companies run parts of your system. You cannot change their settings, and you can ask.
Send the questions in writing. Keep the answers with the date.

CISA publishes its own list, "Post Quantum Questions to Ask Your Vendors".
Source: [CISA post-quantum cryptography initiative](https://www.cisa.gov/quantum), verified 2026-12-03.

## Every vendor

1. Which of your services negotiate a hybrid post-quantum key exchange today? Which group?
2. Is it on by default, or must I turn it on? Where is the setting?
3. Do you accept classical connections also? Can I refuse them for my account?
4. What is your date for the services that do not have it?
5. How can I check it myself, from outside?

Question 5 matters most. An answer that you cannot check is a promise, not a fact.

## Cloud and CDN

6. Which key exchange do you use from your edge to my origin server?
7. Do your load balancers pass a large first TLS message with no change? A hybrid handshake has a larger one.
8. Which key exchange do your internal links use, between your own data centers?
9. Do your logs show the negotiated group for each connection?

## SaaS

10. Which key exchange do your web application and your API use?
11. Which key exchange do your integrations use when they connect to my systems?
12. How do you protect the data that you store for me? Which keys, and who holds them?
13. If I rotate my API keys and passwords now, does the rotation itself cross a hybrid connection?

## Appliances and devices

Examples: firewalls, VPN gateways, printers, industrial devices.

14. Which firmware version adds post-quantum key exchange? Is my model in the plan?
15. If my model gets no update, what do you recommend?
16. Does the device inspect TLS traffic? If so, does it pass a hybrid handshake, or does it drop it?
17. How is the firmware signed, and what is your plan for post-quantum firmware signatures?

## What to do with the answers

| Answer | Do this |
|---|---|
| "Yes, on by default" | Check it. Write down the date. |
| "Yes, as a setting" | Turn it on. Check it. |
| "On our roadmap", with a date | Put the date in your calendar. Ask again then. |
| No answer, or no date | Mark the vendor as a risk in your inventory. |

## Check

For each vendor with a public endpoint:

```
pqtk-check vendor-domain.example
```

The checker reads only what every visitor can see. It contacts only the hosts that you name.

Next: [7. How to explain this to management](07-management.md)
