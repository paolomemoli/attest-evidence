# The 72-hour test

Everything below runs before a single line is written for a client. The
test does not ask "would you buy this?" — it asks for money.

## The bar

| Signal | Meaning | If it fails |
|---|---|---|
| ≥3 replies from 20 sends | The channel works | Fix the message, not the product |
| ≥1 paid invoice | The product works | Fix the offer |
| ≥1 answer marked NOT EVIDENCED | The harvester finds real gaps | The harvester is a typist |

The third bar matters and is easy to miss. If every answer comes back clean,
the harvester found nothing because there was nothing to find, and the product
is just a template engine with a nice story.

## Day 0 — the list (30 minutes, free)

```bash
python3 -m attest prospects --limit 40
```

G-Cloud 15 is the register: every supplier on it sells software to the UK
public sector, which means their enterprise and NHS buyers send them vendor
security questionnaires. The list is public, nameable and already filtered —
these are companies that answer questionnaires for a living.

The finder drops the two kinds of company that are not the buyer:

- **Already certified** — they can answer their own form.
- **Security consultancies** — they sell the thing we sell.

## Day 1 — the artefact (2 hours, free)

Pick one prospect with a public GitHub organisation. Harvest it.

```bash
python3 -m attest review ~/work/acme-src --client "Acme Ltd"
```

Read the review. Then harvest it for the full pack:

```bash
python3 -m attest harvest ~/work/acme-src \
    --out /tmp/acme-pack --client "Acme Ltd" --by "Your Name"
```

Open every citation in the pack. If one does not support its answer, the
rule is wrong — fix it before you send anything. A prospect who opens a
citation and finds nothing there will not reply to the second email.

Redact before it goes near a stranger: remove the company name from the
statement, and pick a different client name. The pack must look like it was
produced for a shop, not for the prospect you found it on.

## Day 1 — the review, which is the sell

The readiness review is the product that gets bought first. It costs nothing
to run, takes 30 minutes, and its by-product is the pack.

```bash
python3 -m attest review ~/work/acme-src --client "Acme Ltd" --out /tmp/acme-review.md
```

> **You are not a target yet.** A prospect that already evidences 25 of 25
> technical controls does not need this. The register is full of them.

## Day 2 — the send (90 minutes, free)

Twenty named prospects. The email is short, names a real artefact, and asks
for a small amount of money to prove it.

> Subject: your next security questionnaire — free readiness check
>
> Hi {name},
>
> {company} is on G-Cloud, so your buyers' security teams will send you a
> vendor questionnaire at some point. Usually it arrives with a deadline and
> nobody owns it.
>
> I built a tool that answers it from your own code — your CI config, your
> policies, your repo — and cites the file every answer came from. No
> guessing: where it cannot find evidence, it says so rather than inventing
> an answer.
>
> I ran it against a shop similar to yours. Here is what it found, with the
> gaps listed and nothing invented:
>
> {attach the redacted review}
>
> The review is free and it is 30 minutes of my time. If it is useful and you
> want the actual answered pack — traceable, signed, and checked against your
> buyer's version of the form — that is {price}. If it is not useful, tell me
> which part is wrong and I will fix it.
>
> {name}

Send it to the published contact address, or to the person it names. The
addresses on the register are real tender and procurement inboxes, so the
first email reaches someone who handles questionnaires.

## Day 3 — the close (30 minutes)

Reply handling. The only thing that matters in the first reply is whether
there is a deadline. If there is, the pack sells itself. If there is not,
offer the review again and move on.

**Success:** ≥1 paid invoice.
**Kill:** 0 paid after 20 sends and 5 posts — the offer is wrong, not the
product.

## Pricing

The team priced the engagement at **£1,500–3,000** against what it protects
(a UK supplier's enterprise pipeline) and what it costs the buyer (three
weeks of a founder's time, or a consultant's day rate for a fortnight).

Start at the **£500 paid pilot**: one control family, 48 hours, one follow-up
round. It is small enough to be an easy yes and it filters the people who
will never buy the full pack. Then £1,500–3,000 per full pack, plus an
annual re-attestation when the estate moves.

Two rails, and the difference matters:

- **Readiness review** — flat fee, no commitment. £500.
- **Attestation pack** — £1,500–3,000, signed, traceable.

The review is also the qualification instrument. It costs 30 minutes and it
tells you whether the shop has a security function already.

## What you must be able to do yourself

Three things the agent cannot do for you, and should not:

1. **Sign.** The attestation is a named human's statement about a client's
   security posture. It is your name, your liability, your judgement about
   what is true. Professional indemnity cover is ~£90–150/yr and turns "I
   can't sign that" into "I can sign that".
2. **Send.** The email goes from you. The reply comes to you. The judgement
   about whether a shop is worth your afternoon is yours.
3. **Decide the price.** £1,500–3,000 is a number you have to believe.

## The honest risk

The readiness review is the strongest asset because it is *not* the thing
questionnaire automation does. But it is also a service, which means it is
your time, and it does not compound on its own. The compounding part is the
rule library: every false positive you fix makes the next engagement cheaper,
and that library is the thing you would sell if you ever stopped doing the
work.

Everything else about this business is a decision you have to make. The
harness does the harvesting; the judgement, the signature and the price are
yours.
