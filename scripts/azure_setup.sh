#!/usr/bin/env bash
# azure_setup.sh - Azure resources for the cloud deployment. Run in AZURE CLOUD SHELL (Bash).
#
# Uses your EXISTING VM and resource group. Creates, in the same region:
#   - a system-assigned managed identity on the VM (no keys or passwords in code)
#   - Azure Key Vault (RBAC mode, purge protection) with an RSA-3072 key: the KEK
#   - a private Storage account + container 'raw' (no public access, no shared keys, TLS 1.2)
#   - role assignments scoped to exactly those resources:
#       VM identity  -> Key Vault Crypto User          (wrap/unwrap only, cannot export the key)
#       VM identity  -> Storage Blob Data Contributor  (on the 'raw' container only)
#       you          -> Key Vault Crypto Officer       (to create / rotate the key)
#
# Edit the four variables, then:   bash azure_setup.sh
# Cost: Key Vault standard is charged per operation (cents for this project); Storage LRS per GB.
set -euo pipefail

RG="${RG:-rg-cst4067}"                       # your existing resource group
VM="${VM:-ubuntu-w7-M01081595}"              # your existing VM
SUFFIX="${SUFFIX:-m01081595}"                # makes names globally unique (lower case, digits)
KV="${KV:-kv-ms-$SUFFIX}"                    # 3-24 chars
SA="${SA:-stms$SUFFIX}"                      # 3-24 lower-case letters/digits

LOCATION=$(az vm show -g "$RG" -n "$VM" --query location -o tsv)
SUB=$(az account show --query id -o tsv)
ME=$(az ad signed-in-user show --query id -o tsv)
echo "Subscription $SUB | RG $RG | VM $VM | region $LOCATION"

echo "==> 1/5 VM managed identity"
PRINCIPAL=$(az vm identity assign -g "$RG" -n "$VM" --query systemAssignedIdentity -o tsv)
echo "VM identity: $PRINCIPAL"

echo "==> 2/5 Key Vault + RSA-3072 key"
az keyvault create -g "$RG" -n "$KV" -l "$LOCATION" --enable-rbac-authorization true \
  --enable-purge-protection true --retention-days 7 -o none
KV_ID=$(az keyvault show -n "$KV" --query id -o tsv)
az role assignment create --assignee "$ME" --role "Key Vault Crypto Officer" --scope "$KV_ID" -o none
echo "Waiting 60 s for the role assignment to take effect..."; sleep 60
az keyvault key create --vault-name "$KV" -n migratesafe-kek --kty RSA --size 3072 \
  --ops wrapKey unwrapKey -o none
az role assignment create --assignee-object-id "$PRINCIPAL" --assignee-principal-type ServicePrincipal \
  --role "Key Vault Crypto User" --scope "$KV_ID" -o none

echo "==> 3/5 Private storage account + 'raw' container"
az storage account create -g "$RG" -n "$SA" -l "$LOCATION" --sku Standard_LRS --kind StorageV2 \
  --min-tls-version TLS1_2 --allow-blob-public-access false --allow-shared-key-access false \
  --https-only true -o none
SA_ID=$(az storage account show -g "$RG" -n "$SA" --query id -o tsv)
az role assignment create --assignee "$ME" --role "Storage Blob Data Contributor" --scope "$SA_ID" -o none
sleep 30
az storage container create --account-name "$SA" -n raw --auth-mode login --public-access off -o none
az role assignment create --assignee-object-id "$PRINCIPAL" --assignee-principal-type ServicePrincipal \
  --role "Storage Blob Data Contributor" --scope "$SA_ID/blobServices/default/containers/raw" -o none

echo "==> 4/5 Evidence"
az keyvault key show --vault-name "$KV" -n migratesafe-kek --query "{kid:key.kid, kty:key.kty, size:key.n, ops:key.keyOps}" -o json | head -6
az storage account show -g "$RG" -n "$SA" --query "{publicAccess:allowBlobPublicAccess, sharedKey:allowSharedKeyAccess, tls:minimumTlsVersion}" -o table
az role assignment list --assignee "$PRINCIPAL" --all --query "[].{role:roleDefinitionName, scope:scope}" -o table

echo "==> 5/5 Values for the VM (put them in ~/.migratesafe.env on the VM)"
cat <<EOF
export MS_KEY_PROVIDER=azure
export MS_KEYVAULT_URL=https://$KV.vault.azure.net
export MS_KEYVAULT_KEY=migratesafe-kek
export MS_BLOB_ACCOUNT=$SA
EOF
