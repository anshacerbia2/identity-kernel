#!/usr/bin/env bash
# Gives a service account the kc-admin-api client scope, as a default scope. From
# Keycloak 26.8.2 the Admin REST API accepts a bearer token only when it carries that scope and the
# Admin API's audience; Keycloak creates the scope in every realm and assigns it to admin-cli and
# security-admin-console alone, so an account of our own needs it or every admin call answers 401.
#
#   ./admin-api-scope.sh                                   # realm-apply in master
#   ./admin-api-scope.sh identity-control scnehaux         # identity-control's accounts
#   ./admin-api-scope.sh identity-control-registration scnehaux
#
# create-apply-client.sh runs it for a new account, as identity-control's scripts do for theirs. Run it
# once for each account on a server whose accounts were made before the move to 26.8.2, after the
# stack runs 26.8.2 and before realm-apply or identity-control calls the Admin API. It changes
# nothing when the scope is already assigned, and stops when the running Keycloak has no such scope.
set -euo pipefail
cd "$(dirname "$0")"

set -a
# shellcheck disable=SC1091
. ./.env
set +a

client_id="${1:-${REALM_APPLY_CLIENT_ID:-realm-apply}}"
realm="${2:-master}"

kcadm() {
	docker compose exec -T keycloak /opt/keycloak/bin/kcadm.sh "$@" --config /tmp/kcadm.config
}

kcadm config credentials --server http://localhost:8080 --realm master \
	--user "${KC_BOOTSTRAP_ADMIN_USERNAME:-admin}" --password "$KC_BOOTSTRAP_ADMIN_PASSWORD" >/dev/null

id_of() { sed -n 's/.*"id" *: *"\([^"]*\)".*/\1/p' | head -n 1; }

client="$(kcadm get clients -r "$realm" -q "clientId=$client_id" --fields id | id_of)"
[ -n "$client" ] || { echo "admin-api-scope: no client $client_id in realm $realm" >&2; exit 1; }

scope="$(kcadm get client-scopes -r "$realm" --fields id,name |
	tr -d '\n' | sed 's/},/}\n/g' | grep '"name" *: *"kc-admin-api"' | id_of || true)"
[ -n "$scope" ] || { echo "admin-api-scope: realm $realm has no kc-admin-api scope; is the stack on Keycloak 26.8.2 or later?" >&2; exit 1; }

if kcadm get "clients/$client/default-client-scopes" -r "$realm" --fields id | grep -q "\"$scope\""; then
	echo "admin-api-scope: $client_id in realm $realm already has kc-admin-api as a default scope; nothing changed." >&2
	exit 0
fi
kcadm update "clients/$client/default-client-scopes/$scope" -r "$realm" >/dev/null
echo "admin-api-scope: $client_id in realm $realm now has kc-admin-api as a default scope." >&2
