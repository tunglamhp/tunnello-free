#!/bin/sh
# check-public-snapshot.sh — keep hosted/commercial code out of the
# public MIT snapshot (Wave 5 Track A).
#
# The public core must never gain a billing/subscription subsystem by
# accident when a hosted tree is snapshotted. This guard therefore
# fails on STRONG markers only — things that essentially never occur
# in honest core code or prose:
#
#   1. Paths: a directory or module file named for a commercial
#      subsystem (billing/, pricing.rs, checkout/, subscriptions/,
#      paywall/, payments/ as a path component).
#   2. Identifiers: compound commercial names in code
#      (BillingPlan, SubscriptionTier, PriceId, price_id, plan_id,
#      checkout_session, stripe_*, paddle_*, lemon_squeezy, paywall),
#      snake_case names with a price/amount/fee component
#      (monthly_price, price_minor, amount_vnd, subscription_fee),
#      and invoice/entitlement/payment/webhook-secret compounds
#      (invoice_total, Entitlement, PaymentGateway, webhook_secret).
#   3. Config keys: "price": / "plan": / "tier": / "amount_cents":
#      with a value, plus any key with a price/amount/fee component
#      (plan_price_vnd, monthly_price, price_vnd) with a numeric or
#      quoted value, in JSON/TOML/YAML files.
#   4. Price displays: $9/month, 99.000 VND/thang, and bare amounts
#      with a currency unit (99.000 VND, 9 USD, $99, $9.99).
#
# Generic single words — billing, plan, price, commercial — in prose
# do NOT fail: the README honestly says "no billing yet", the slug
# blocklist reserves the word "billing", and the claim register
# talks about commercial use. Failing on those would train everyone
# to ignore or bypass the guard. `--self-test` proves both sides
# with fixtures: generic prose passes, planted commercial code fails.
#
# Usage:
#   scripts/check-public-snapshot.sh [root]   # default: repo root
#   scripts/check-public-snapshot.sh --self-test
#
# Exit 0 = clean, 1 = strong marker found (listed), 2 = usage error.
# The script excludes itself (it necessarily contains the patterns),
# .git, and target/ build output.
set -eu

SELF_NAME="check-public-snapshot.sh"

scan() {
    root="$1"
    [ -d "$root" ] || { echo "check-public-snapshot: not a directory: $root" >&2; exit 2; }
    hits=0

    # 1) Path components naming a commercial subsystem.
    path_hits=$(find "$root" \
        \( -name .git -o -name target \) -prune -o \
        -type f -print | grep -E \
        '(^|/)(billing|pricing|checkout|subscriptions?|paywall|payments)(/|[_.-])|(^|/)(billing|pricing|checkout|paywall)\.(rs|ts|js|py|go|json|toml|ya?ml|md)$' \
        | grep -v "$SELF_NAME" || true)
    if [ -n "$path_hits" ]; then
        echo "STRONG commercial path(s):" >&2
        echo "$path_hits" >&2
        hits=1
    fi

    # 2) Compound commercial identifiers in file contents.
    # Note: bare words payment/invoice in a reserved-slug list do not
    # match — compounds are required (payment_*, Payment[A-Z],
    # invoice_*, Invoice[A-Z]); entitlement/webhook-secret are strong
    # enough bare. Snake components are boundary-checked so innocent
    # names (coffee, repayment, feedback) never match.
    ident_hits=$(grep -RInIE \
        --exclude-dir=.git --exclude-dir=target \
        --exclude="$SELF_NAME" \
        '\b(BillingPlan|SubscriptionTier|PriceId|price_id|plan_id|checkout_session|stripe_[a-z]|paddle_[a-z]|lemon_squeezy|lemonsqueezy|paywall)\b|\b([a-z][a-z0-9]*_)*(price|amount|fee)(_[a-z0-9]+)+\b|\b[a-z][a-z0-9]*(_[a-z0-9]+)*_(price|amount|fee)\b|\b(invoice|payment|entitlement|billing|checkout|subscription|pricing)_[a-z]|\b(Invoice|Payment|Entitlement|Billing|Checkout|Subscription|Pricing)[A-Z]|\b[Ee]ntitlements?\b|[Ww]ebhook[_-]?[Ss]ecret|\b(price|amount|fee|invoice|payment|entitlement|webhook)[A-Z]|\b[a-z][A-Za-z]*(Price|Amount|Fee)([A-Z]|\b)|\b[A-Z][A-Za-z]*(Price|Amount|Fee|Invoice|Entitlement|Payment|Webhook)[A-Z]' \
        "$root" 2>/dev/null || true)
    if [ -n "$ident_hits" ]; then
        echo "STRONG commercial identifier(s):" >&2
        echo "$ident_hits" >&2
        hits=1
    fi

    # 3) Price/plan config keys with values (config files only).
    key_hits=$(grep -RInIE \
        --exclude-dir=.git --exclude-dir=target \
        --exclude="$SELF_NAME" \
        --include='*.json' --include='*.toml' --include='*.yaml' --include='*.yml' \
        '"([a-z0-9]+_)*(price|amount|fee|plan|tier)(_[a-z0-9]+)*"[[:space:]]*:[[:space:]]*["0-9]|^[[:space:]]*"?([a-z0-9]+_)*(price|amount|fee|plan|tier)(_[a-z0-9]+)*"?[[:space:]]*[:=][[:space:]]*["0-9]' \
        "$root" 2>/dev/null || true)
    if [ -n "$key_hits" ]; then
        echo "STRONG commercial config key(s):" >&2
        echo "$key_hits" >&2
        hits=1
    fi

    # 4) Price displays with a billing period.
    price_hits=$(grep -RInIE \
        --exclude-dir=.git --exclude-dir=target \
        --exclude="$SELF_NAME" \
        '[$€£][0-9]+(\.[0-9]{2})?[[:space:]]*/[[:space:]]*(mo|month|yr|year)\b|[0-9][0-9.,]*[[:space:]]*(USD|VND|EUR|₫)[[:space:]]*/[[:space:]]*(tháng|thang|month)\b|[0-9][0-9.,]*[[:space:]]*(USD|VND|EUR|₫)\b|[$€£]([0-9]{2,}|[0-9]+\.[0-9]{2})\b' \
        "$root" 2>/dev/null || true)
    if [ -n "$price_hits" ]; then
        echo "STRONG price display(s):" >&2
        echo "$price_hits" >&2
        hits=1
    fi

    return $hits
}

self_test() {
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT INT TERM

    # Fixture A: generic prose + reserved-word usage must PASS.
    mkdir -p "$tmp/clean/docs" "$tmp/clean/crates/demo/src"
    cat > "$tmp/clean/README.md" <<'EOF'
# Demo
Not released; no billing or multi-user hosting yet.
Trademark clearance before commercial use is pending.
Our plan is simple, and the price of honesty is low.
EOF
    cat > "$tmp/clean/crates/demo/src/slug.rs" <<'EOF'
pub const RESERVED: &[&str] = &["billing", "payment", "checkout"];
// Money / billing impersonation words are reserved slugs.
EOF
    cat > "$tmp/clean/docs/claim-register.md" <<'EOF'
| Commercial launch | BLOCK | legal review pending |
EOF
    # Innocent lookalikes: component-boundary checks must not flag
    # coffee/repayment/feedback, reserved slug words, or shell $1.
    cat > "$tmp/clean/crates/demo/src/innocent.rs" <<'EOF'
pub const RESERVED: &[&str] = &["payment", "payments", "invoice"];
// repayment by delay; feedback amount of coffee is not a price.
pub fn coffee_feedback() {}
EOF
    printf 'name = "demo"\nchecksum = "abcfeedef"\n' > "$tmp/clean/config.toml"
    printf 'echo "$1 $2"\n' > "$tmp/clean/run.sh"
    if ! scan "$tmp/clean" 2>"$tmp/clean.log"; then
        echo "self-test FAIL: generic prose was flagged:" >&2
        cat "$tmp/clean.log" >&2
        exit 1
    fi
    echo "self-test: generic billing/plan/price/commercial prose passes"

    # Fixture B: planted commercial subsystem must FAIL each way.
    mkdir -p "$tmp/dirty/crates/demo/src/billing"
    echo 'pub struct BillingPlan { pub price_id: String }' \
        > "$tmp/dirty/crates/demo/src/billing/mod.rs"
    if scan "$tmp/dirty" 2>"$tmp/dirty.log"; then
        echo "self-test FAIL: planted billing module was not flagged" >&2
        exit 1
    fi
    echo "self-test: planted commercial module/identifiers flagged"

    mkdir -p "$tmp/dirty2"
    printf '{"plan": "pro", "price": 9}\n' > "$tmp/dirty2/config.json"
    printf 'Only $9/month for the pro tier.\n' > "$tmp/dirty2/page.md"
    if scan "$tmp/dirty2" 2>"$tmp/dirty2.log"; then
        echo "self-test FAIL: planted price config/display was not flagged" >&2
        exit 1
    fi
    echo "self-test: planted price config/display flagged"

    # Fixture C: ordinary variants (QC Wave 5 Medium-1) — each case
    # in its own tree so every one is proven to fail on its own.
    n=0
    for marker in \
        'monthly_price = 99000' \
        'price_minor = 99000' \
        'amount_vnd = 99000' \
        'plan_price_vnd = 99000' \
        'subscription_fee = 99000' \
        'let invoice_total = 0;' \
        'struct Entitlement;' \
        'let webhook_secret = load();' \
        'struct PaymentGateway;' \
        'let price_vnd = 99000;' \
        'Chỉ 99.000 VND cho gói này.' \
        'Only 9 USD today.' \
        'Only $99 today.' \
        'let webhookSecret = load();' \
        'let monthlyPrice = 0;' \
        'let billing_account = 0;' \
        'let subscription_id = 0;'
    do
        n=$((n + 1))
        mkdir -p "$tmp/case$n"
        printf '%s\n' "$marker" > "$tmp/case$n/file.rs"
        if scan "$tmp/case$n" 2>"$tmp/case$n.log"; then
            echo "self-test FAIL: variant not flagged: $marker" >&2
            exit 1
        fi
    done
    # Config-key variants in JSON/TOML/YAML shapes.
    mkdir -p "$tmp/case-json" "$tmp/case-toml" "$tmp/case-yaml"
    printf '{"price_vnd": 99000}\n' > "$tmp/case-json/config.json"
    printf 'monthly_price = 99000\n' > "$tmp/case-toml/config.toml"
    printf 'amount_vnd: 99000\n' > "$tmp/case-yaml/config.yaml"
    for d in case-json case-toml case-yaml; do
        if scan "$tmp/$d" 2>"$tmp/$d.log"; then
            echo "self-test FAIL: config variant not flagged: $d" >&2
            exit 1
        fi
    done
    echo "self-test: $n identifier/display variants + 3 config variants flagged"
    echo "check-public-snapshot self-test: PASS"
}

case "${1:-}" in
    --self-test)
        self_test
        ;;
    "")
        root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
        if scan "$root"; then
            echo "check-public-snapshot: clean ($root)"
        else
            echo "check-public-snapshot: BLOCKED — commercial marker in public tree" >&2
            exit 1
        fi
        ;;
    *)
        if scan "$1"; then
            echo "check-public-snapshot: clean ($1)"
        else
            echo "check-public-snapshot: BLOCKED — commercial marker in public tree" >&2
            exit 1
        fi
        ;;
esac
