# The plain-language guide

This guide is for people who are not cryptographers: a founder, a lead engineer with no security team, an IT manager.
It answers three questions: am I affected, what do I do first, and how do I confirm that it worked.

Each page is short. Read them in order, or go to the one that you need.

| Page | Read it when |
|---|---|
| [1. What changed and what did not](01-what-changed.md) | You read a headline and want the facts. |
| [2. Are you affected?](02-are-you-affected.md) | You want to know what applies to your setup. |
| [3. The first hour](03-first-hour.md) | You want to act now. |
| [4. The first month](04-first-month.md) | The quick steps are done. |
| [5. What you cannot fix yet](05-cannot-fix-yet.md) | You want to know what stays open. |
| [6. Questions to ask your vendors](06-vendor-questions.md) | Other companies run parts of your system. |
| [7. How to explain this to management](07-management.md) | You must ask for time or money. |
| [8. Cloud quick references](08-cloud.md) | A cloud provider ends TLS for you. |
| [9. Rotate what was exposed](09-rotate.md) | Your connections are fixed and your old secrets are not. |
| [10. Outside this project](10-outside.md) | You ask about email, messaging, signing, disks, or cryptocurrency. |

## The rules of this guide

- **Each fact has a source and a date.** The date is the day that someone read the source. A fact can go out of date.
- **Each instruction ends with a check.** If you cannot check a step, you do not know that it worked.
- **An inference has the label "inference".** The guide does not present a guess as a fact.
- **The guide uses exact words.** No tool makes a system "quantum safe". A tool protects one thing, and the guide says which.

The commands in this guide come from the Post Quantum Toolkit. [The checker](../checker.md) is the one that you need most.
