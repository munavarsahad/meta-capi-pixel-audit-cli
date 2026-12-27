# meta-capi-pixel-audit-cli

A zero-dependency Python command-line tool that audits **Meta Pixel** (browser) and **Meta Conversions API** (server) event payloads for eCommerce stores. It checks whether browser and server events can be deduplicated, how much customer information the server events carry, whether UTM parameters are clean, and whether Purchase events agree between the Pixel and the Conversions API.

Built by Munavar Sahad, [Meta Ads expert Dubai](https://www.munavarsahad.pro/p/meta-ads-expert-dubai), for store owners and developers who send the same conversion from both the browser and the server and want to confirm that Meta counts it once, with the right value and currency.

## What It Checks

### 1. event_id deduplication
Meta deduplicates a browser event and a server event when both carry the **same `event_name` and the same `event_id`**. The tool pairs Pixel and Conversions API events and reports:

- `EVENT_ID_MISSING`: a conversion event has no `event_id`, so the two copies cannot be deduplicated.
- `EVENT_ID_PLACEHOLDER`: `event_id` is a value such as `undefined` or `null`.
- `DEDUP_EVENT_ID_MISMATCH`: a Purchase for the same `order_id` uses a different `event_id` on the Pixel and on the server, so the purchase is counted twice.
- `DEDUP_NAME_MISMATCH`: the same `event_id` is sent with different event names (for example `Purchase` and `purchase`).
- `DUPLICATE_EVENT_IN_CHANNEL`: the same event is sent twice on one channel.
- `PURCHASE_ORDER_SENT_TWICE`: one `order_id` appears in several Purchase events on the same channel with different `event_id` values.
- `DEDUP_OUTSIDE_WINDOW`: the browser and server copies are more than 48 hours apart.
- `PIXEL_EVENT_WITHOUT_SERVER` and `SERVER_EVENT_WITHOUT_PIXEL`: a conversion exists on only one side.

### 2. Customer information coverage (Event Match Quality inputs)
For every Conversions API event the tool reports how many events include each customer information parameter (`em`, `ph`, `fn`, `ln`, `ct`, `st`, `zp`, `country`, `external_id`, `client_ip_address`, `client_user_agent`, `fbp`, `fbc`) and flags:

- `PII_NOT_HASHED` and `EMAIL_PLAINTEXT`: email, phone, name, or address fields that are not lowercase SHA-256 hashes.
- `HASH_UPPERCASE`: a hash written in uppercase hex.
- `PHONE_FORMAT`: a phone number that still has a leading `+` or `00`.
- `FBP_FORMAT` and `FBC_FORMAT`: malformed `_fbp` or `_fbc` cookie values.
- `EMQ_NO_EMAIL_OR_PHONE`, `EMQ_NO_IP_OR_UA`, `EMQ_LOW_COVERAGE`: weak matching data.

### 3. UTM hygiene
From each `event_source_url` the tool flags uppercase UTM keys (`UTM_Source`), mixed-case `utm_source` or `utm_medium` values, repeated UTM keys, spaces in UTM values, empty UTM values, a missing `utm_medium`, and `http://` source URLs. It also notes when a URL carries `fbclid` but `user_data.fbc` is missing.

### 4. Purchase consistency
- `PURCHASE_VALUE_MISSING`, `PURCHASE_VALUE_INVALID`, `PURCHASE_VALUE_ZERO`
- `PURCHASE_CURRENCY_MISSING`, `PURCHASE_CURRENCY_INVALID`, `PURCHASE_CURRENCY_CASE`
- `PURCHASE_CURRENCY_UNEXPECTED`: the currency is not in the list you pass with `--currencies` (for example `AED,SAR` for UAE and Saudi stores).
- `PURCHASE_CONTENT_IDS_MISSING`, `PURCHASE_NUM_ITEMS_MISMATCH`
- `PAIR_VALUE_MISMATCH`, `PAIR_CURRENCY_MISMATCH`, `PAIR_ORDER_ID_MISMATCH`, `PAIR_CONTENT_IDS_MISMATCH`: the Pixel and server copies of the same purchase disagree.
- `EVENT_TIME_MILLISECONDS`: `event_time` sent in milliseconds instead of seconds.
- `ACTION_SOURCE_MISSING`: required on Conversions API events.

## Requirements

- Python 3.9 or newer
- No external packages

## Quick Start

```bash
git clone https://github.com/munavarsahad/meta-capi-pixel-audit-cli.git
cd meta-capi-pixel-audit-cli

# Audit the clean sample (exit code 0)
python3 meta_capi_audit.py fixtures/clean_paired_events.json --currencies AED,SAR

# Audit the sample with common tracking problems (exit code 1)
python3 meta_capi_audit.py fixtures/problem_events.json --currencies AED
```

Sample output for the clean fixture:

```text
Events: 4 total (2 pixel, 2 Conversions API)
Deduplication: 2 paired, 0 mismatched, 0 pixel-only, 0 server-only
Server parameter coverage: em 2/2, ph 2/2, fn 1/2, ln 0/2, ge 0/2, db 0/2, ct 1/2, st 0/2, zp 0/2, country 1/2, external_id 1/2, client_ip_address 2/2, client_user_agent 2/2, fbp 2/2, fbc 1/2
Summary: 0 error(s), 0 warning(s), 0 info
```

## Input Formats

The tool reads JSON or JSON Lines from files or standard input.

1. **Paired export** with browser and server events in one file:

```json
{
  "pixel":  [{ "event_name": "Purchase", "event_id": "order-1042-purchase", "custom_data": { "value": 298.0, "currency": "AED" } }],
  "capi":   [{ "event_name": "Purchase", "event_id": "order-1042-purchase", "event_time": 1798301102, "action_source": "website", "user_data": {}, "custom_data": { "value": 298.0, "currency": "AED" } }]
}
```

2. **Conversions API request body**: `{ "data": [ ... ] }`
3. **Array of events**, where each event has `"channel": "pixel"` or `"channel": "server"`
4. **Separate files**:

```bash
python3 meta_capi_audit.py --pixel browser_events.json --capi server_events.json
```

Pixel events may use `eventID` instead of `event_id`; both are read.

### Where to get the payloads
- **Server events**: log the JSON body your server sends to the Conversions API endpoint before it is sent.
- **Browser events**: in your browser developer tools, filter network requests for `facebook.com/tr`, or temporarily wrap `fbq` and record the `eventID` option passed as the fourth argument, for example `fbq('track', 'Purchase', { value: 298.0, currency: 'AED' }, { eventID: 'order-1042-purchase' })`.

Only audit payloads from stores you own or are allowed to review, and remove or hash personal data before sharing exported files.

## CLI Options

| Flag | Description |
|---|---|
| `--pixel FILE` | File with browser (Pixel) events. Can be repeated. |
| `--capi FILE` | File with server (Conversions API) events. Can be repeated. |
| `--currencies AED,SAR` | Expected ISO 4217 currencies. Other currencies raise a warning. |
| `--json` | Print the full report as JSON, for CI or dashboards. |
| `--strict` | Exit with code 1 on warnings as well as errors. |
| `--version` | Show the version. |

Exit codes: `0` no errors, `1` errors found (or warnings with `--strict`), `2` input could not be read.

## Programmatic Usage

```python
from meta_capi_audit import parse_text, audit

with open("fixtures/problem_events.json", encoding="utf-8") as fh:
    events = parse_text(fh.read())

report = audit(events, currencies=["AED"])
for finding in report["findings"]:
    print(finding["severity"], finding["code"], finding["message"])
```

The module also includes `sha256_normalised(value, kind)`, a helper that trims, lowercases, and hashes email addresses (and strips non-digits from phone numbers) the way Meta expects.

## Running the Tests

```bash
python3 -m unittest discover -s tests -v
```

The 28 tests cover clean paired events, missing and placeholder `event_id` values, event name case, event_id mismatches for the same order, duplicate server purchases, plain-text email and phone values, millisecond timestamps, missing `action_source`, Purchase value and currency problems, UTM hygiene, low customer information coverage, all supported input shapes, and the command-line exit codes.

## Limitations

- The tool audits exported payloads. It does not call Meta, read Events Manager, or measure the Event Match Quality score that Meta shows.
- Deduplication rules follow Meta's documented match on `event_name` plus `event_id`. Always confirm results in Events Manager with Test Events.

## About the Author

Maintained by **Munavar Sahad**, [Meta Ads expert Dubai](https://www.munavarsahad.pro/p/meta-ads-expert-dubai), based in Dubai, United Arab Emirates. His work covers Meta Ads, conversion tracking, and eCommerce growth for stores in the UAE:

- [eCommerce consultant UAE](https://www.munavarsahad.pro/p/ecommerce-consultant-uae)
- [eCommerce SEO UAE](https://www.munavarsahad.pro/p/ecommerce-seo-uae)
- [SEO specialist in Dubai](https://www.munavarsahad.pro/p/seo-specialist-dubai)
- [Arabic SEO UAE](https://www.munavarsahad.pro/p/arabic-seo-uae)

## License

MIT
