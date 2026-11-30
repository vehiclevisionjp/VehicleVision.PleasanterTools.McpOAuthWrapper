#!/usr/bin/env bash
# #216 実機試験用の OpenLDAP（osixia/openldap:1.5.0）。vv216- 名のコンテナだけを扱う。
# 使い方: bash ldap-up.sh <workdir>
#   workdir/ldap-certs に、試験用の CA・サーバー証明書（SAN は localhost・vv216-ldap・127.0.0.1。別名 vv216-ldap-alt には含めない）と、
#   信頼されない別の CA を openssl で作る。秘密（LDAP の管理者・利用者のパスワード）は workdir の ldap.env に乱数で作る。
set -euo pipefail
export MSYS_NO_PATHCONV=1
WORK="$(cd "$1" && pwd -W 2>/dev/null || pwd)"
NET=vv216-net
C=vv216-ldap
CERTS="$WORK/ldap-certs"
mkdir -p "$CERTS"
r() { head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20; }
if [ ! -f "$WORK/ldap.env" ]; then
  printf 'LDAP_ADMIN_PASSWORD=Aa1%s\nLDAP_SEARCH_PASSWORD=Aa1%s\nLDAP_USER_PASSWORD=Aa1%s\nLDAP_USER2_PASSWORD=Aa1%s\nLDAP_USER3_PASSWORD=Aa1%s\n' "$(r)" "$(r)" "$(r)" "$(r)" "$(r)" > "$WORK/ldap.env"
fi
. "$WORK/ldap.env"
if [ ! -f "$CERTS/server.crt" ]; then
  cd "$CERTS"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 30 -subj "/CN=vv216 test CA" >/dev/null 2>&1
  openssl req -x509 -newkey rsa:2048 -nodes -keyout other-ca.key -out other-ca.crt -days 30 -subj "/CN=vv216 other CA" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=vv216-ldap" >/dev/null 2>&1
  printf 'subjectAltName=DNS:localhost,DNS:vv216-ldap,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > san.ext
  openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 30 -extfile san.ext >/dev/null 2>&1
  chmod 644 *.key *.crt
fi
docker network inspect $NET >/dev/null 2>&1 || docker network create $NET >/dev/null
docker rm -f $C >/dev/null 2>&1 || true
docker run -d --name $C --network $NET --network-alias vv216-ldap-alt -p "127.0.0.1::389" -p "127.0.0.1::636" \
  -e LDAP_ORGANISATION=vv216 -e LDAP_DOMAIN=example.test -e LDAP_ADMIN_PASSWORD="$LDAP_ADMIN_PASSWORD" \
  -e LDAP_TLS=true -e LDAP_TLS_CRT_FILENAME=server.crt -e LDAP_TLS_KEY_FILENAME=server.key -e LDAP_TLS_CA_CRT_FILENAME=ca.crt \
  -e LDAP_TLS_VERIFY_CLIENT=never -e LDAP_TLS_ENFORCE=false \
  -v "$CERTS:/container/service/slapd/assets/certs:ro" osixia/openldap:1.5.0 --copy-service >/dev/null
# 起動の途中（DH パラメーターの生成など）では TLS 付きの slapd がまだ動かない。ldaps で待ち受けるのを待つ。
for i in $(seq 1 100); do docker exec $C ps aux 2>/dev/null | grep -q "ldaps://" && break; sleep 3; done
sleep 3
for i in $(seq 1 20); do docker exec $C ldapsearch -x -H ldap://localhost -b dc=example,dc=test -D cn=admin,dc=example,dc=test -w "$LDAP_ADMIN_PASSWORD" -s base >/dev/null 2>&1 && break; sleep 2; done
cat > "$WORK/seed.ldif" <<LDIF
dn: ou=people,dc=example,dc=test
objectClass: organizationalUnit
ou: people

dn: cn=search,dc=example,dc=test
objectClass: organizationalRole
objectClass: simpleSecurityObject
cn: search
userPassword: $LDAP_SEARCH_PASSWORD

dn: uid=ldapuser1,ou=people,dc=example,dc=test
objectClass: inetOrgPerson
cn: LDAP User One
sn: One
uid: ldapuser1
userPassword: $LDAP_USER_PASSWORD

dn: uid=ldapuser2,ou=people,dc=example,dc=test
objectClass: inetOrgPerson
cn: LDAP User Two
sn: Two
uid: ldapuser2
userPassword: $LDAP_USER2_PASSWORD

dn: uid=ldapuser22,ou=people,dc=example,dc=test
objectClass: inetOrgPerson
cn: LDAP User Twenty Two
sn: TwentyTwo
uid: ldapuser22
userPassword: $LDAP_USER2_PASSWORD

dn: uid=dom\5cldapuser3,ou=people,dc=example,dc=test
objectClass: inetOrgPerson
cn: LDAP User Three
sn: Three
uid: dom\5cldapuser3
userPassword: $LDAP_USER3_PASSWORD
LDIF
docker cp "$WORK/seed.ldif" $C:/tmp/seed.ldif
docker exec $C ldapadd -x -H ldap://localhost -D cn=admin,dc=example,dc=test -w "$LDAP_ADMIN_PASSWORD" -f /tmp/seed.ldif >/dev/null
# 検索用アカウント（cn=search）に、ツリーの読み取りだけを許す（userPassword は読ませない）。
cat > "$WORK/acl.ldif" <<LDIF
dn: olcDatabase={1}mdb,cn=config
changetype: modify
add: olcAccess
olcAccess: {0}to attrs=userPassword by * break
olcAccess: {1}to * by dn.exact="cn=search,dc=example,dc=test" read by * break
LDIF
docker cp "$WORK/acl.ldif" $C:/tmp/acl.ldif
docker exec $C ldapmodify -Y EXTERNAL -H ldapi:/// -f /tmp/acl.ldif >/dev/null
{
  echo "LDAP_PORT=$(docker port $C 389/tcp | head -1 | awk -F: '{print $NF}')"
  echo "LDAPS_PORT=$(docker port $C 636/tcp | head -1 | awk -F: '{print $NF}')"
} > "$WORK/ldap-ports.env"
echo "started ldap"
