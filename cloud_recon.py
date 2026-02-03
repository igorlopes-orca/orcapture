#!/usr/bin/env python3
"""
Cloud Reconnaissance Script for CTF Challenges
Enumerates cloud metadata, identities, and potential privilege escalation paths.
"""

import json
import os
import subprocess
import socket
import urllib.request
import urllib.error
import base64
import re
from typing import Optional, Dict, Any, List

class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'

def print_header(msg: str):
    print(f"\n{Colors.HEADER}{Colors.BOLD}{'='*60}{Colors.ENDC}")
    print(f"{Colors.HEADER}{Colors.BOLD}[*] {msg}{Colors.ENDC}")
    print(f"{Colors.HEADER}{Colors.BOLD}{'='*60}{Colors.ENDC}")

def print_success(msg: str):
    print(f"{Colors.GREEN}[+] {msg}{Colors.ENDC}")

def print_info(msg: str):
    print(f"{Colors.BLUE}[*] {msg}{Colors.ENDC}")

def print_warning(msg: str):
    print(f"{Colors.YELLOW}[!] {msg}{Colors.ENDC}")

def print_error(msg: str):
    print(f"{Colors.RED}[-] {msg}{Colors.ENDC}")

def print_finding(msg: str):
    print(f"{Colors.CYAN}[FLAG?] {msg}{Colors.ENDC}")

def http_get(url: str, headers: Dict[str, str] = None, timeout: int = 3) -> Optional[str]:
    """Make HTTP GET request."""
    try:
        req = urllib.request.Request(url, headers=headers or {})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode('utf-8')
    except Exception:
        return None

def http_post(url: str, data: Dict, headers: Dict[str, str] = None, timeout: int = 5) -> Optional[str]:
    """Make HTTP POST request."""
    try:
        req = urllib.request.Request(
            url,
            data=json.dumps(data).encode('utf-8'),
            headers=headers or {'Content-Type': 'application/json'}
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode('utf-8')
    except Exception:
        return None

def run_cmd(cmd: str, timeout: int = 10) -> Optional[str]:
    """Run shell command."""
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return result.stdout.strip() if result.returncode == 0 else None
    except Exception:
        return None

def decode_jwt(token: str) -> Optional[Dict]:
    """Decode JWT payload (without verification)."""
    try:
        parts = token.split('.')
        if len(parts) >= 2:
            payload = parts[1]
            # Add padding
            payload += '=' * (4 - len(payload) % 4)
            decoded = base64.urlsafe_b64decode(payload)
            return json.loads(decoded)
    except Exception:
        return None

# ============== CLOUD DETECTION ==============

def detect_cloud() -> str:
    """Detect which cloud provider we're running on."""
    print_header("CLOUD PROVIDER DETECTION")

    # Check AWS
    aws_check = http_get("http://169.254.169.254/latest/meta-data/", timeout=2)
    if aws_check:
        print_success("Detected: AWS")
        return "aws"

    # Check GCP
    gcp_check = http_get("http://metadata.google.internal/computeMetadata/v1/",
                         headers={"Metadata-Flavor": "Google"}, timeout=2)
    if gcp_check:
        print_success("Detected: GCP")
        return "gcp"

    # Check Azure
    azure_check = http_get("http://169.254.169.254/metadata/instance?api-version=2021-02-01",
                          headers={"Metadata": "true"}, timeout=2)
    if azure_check:
        print_success("Detected: Azure")
        return "azure"

    print_warning("Could not detect cloud provider")
    return "unknown"

# ============== AWS ENUMERATION ==============

def enum_aws():
    """Enumerate AWS environment."""
    print_header("AWS ENUMERATION")

    # Instance metadata
    print_info("Fetching instance metadata...")
    instance_id = http_get("http://169.254.169.254/latest/meta-data/instance-id")
    if instance_id:
        print_success(f"Instance ID: {instance_id}")

    region = http_get("http://169.254.169.254/latest/meta-data/placement/region")
    if region:
        print_success(f"Region: {region}")

    # IAM role
    iam_role = http_get("http://169.254.169.254/latest/meta-data/iam/security-credentials/")
    if iam_role:
        print_success(f"IAM Role: {iam_role}")
        creds = http_get(f"http://169.254.169.254/latest/meta-data/iam/security-credentials/{iam_role}")
        if creds:
            creds_json = json.loads(creds)
            print_success(f"Access Key: {creds_json.get('AccessKeyId', 'N/A')}")
            print_warning("Full credentials available - potential for lateral movement")

    # User data (might contain secrets)
    user_data = http_get("http://169.254.169.254/latest/user-data")
    if user_data:
        print_warning("User data found:")
        print(user_data[:500])
        if "password" in user_data.lower() or "secret" in user_data.lower() or "key" in user_data.lower():
            print_finding("User data may contain secrets!")

    # Check for IMDSv2
    token = http_get("http://169.254.169.254/latest/api/token",
                    headers={"X-aws-ec2-metadata-token-ttl-seconds": "21600"})
    if token:
        print_info("IMDSv2 is available")

def enum_aws_cli():
    """Enumerate using AWS CLI if available."""
    print_header("AWS CLI ENUMERATION")

    # Check caller identity
    identity = run_cmd("aws sts get-caller-identity 2>/dev/null")
    if identity:
        print_success(f"Caller Identity:\n{identity}")

    # List S3 buckets
    buckets = run_cmd("aws s3 ls 2>/dev/null")
    if buckets:
        print_success(f"S3 Buckets:\n{buckets}")

    # List secrets
    secrets = run_cmd("aws secretsmanager list-secrets 2>/dev/null")
    if secrets:
        print_finding(f"Secrets Manager:\n{secrets}")

    # List Lambda functions
    lambdas = run_cmd("aws lambda list-functions --region us-east-1 2>/dev/null")
    if lambdas:
        print_success(f"Lambda Functions found")

# ============== GCP ENUMERATION ==============

def enum_gcp():
    """Enumerate GCP environment."""
    print_header("GCP ENUMERATION")

    headers = {"Metadata-Flavor": "Google"}

    # Project info
    project = http_get("http://metadata.google.internal/computeMetadata/v1/project/project-id", headers=headers)
    if project:
        print_success(f"Project ID: {project}")

    # Instance info
    instance = http_get("http://metadata.google.internal/computeMetadata/v1/instance/name", headers=headers)
    if instance:
        print_success(f"Instance: {instance}")

    zone = http_get("http://metadata.google.internal/computeMetadata/v1/instance/zone", headers=headers)
    if zone:
        print_success(f"Zone: {zone}")

    # Service accounts
    sa_list = http_get("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/", headers=headers)
    if sa_list:
        print_success(f"Service Accounts:\n{sa_list}")
        for sa in sa_list.strip().split('\n'):
            sa = sa.strip('/')
            if sa:
                # Get scopes
                scopes = http_get(f"http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/{sa}/scopes", headers=headers)
                if scopes:
                    print_info(f"  {sa} scopes: {scopes[:100]}...")

                # Get token
                token_resp = http_get(f"http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/{sa}/token", headers=headers)
                if token_resp:
                    token_json = json.loads(token_resp)
                    token = token_json.get('access_token', '')
                    print_success(f"  Got access token for {sa}")

                    # Decode token
                    decoded = decode_jwt(token)
                    if decoded:
                        print_info(f"    Token subject: {decoded.get('sub', 'N/A')}")

    # Attributes (might contain secrets)
    attrs = http_get("http://metadata.google.internal/computeMetadata/v1/instance/attributes/?recursive=true", headers=headers)
    if attrs:
        print_warning(f"Instance Attributes:\n{attrs}")

def enum_gcp_cli():
    """Enumerate using gcloud CLI if available."""
    print_header("GCLOUD CLI ENUMERATION")

    # List service accounts
    sas = run_cmd("gcloud iam service-accounts list --format=json 2>/dev/null")
    if sas:
        print_success("Service Accounts found")
        sa_list = json.loads(sas)
        for sa in sa_list:
            print_info(f"  {sa.get('email', 'N/A')}")

    # List secrets
    secrets = run_cmd("gcloud secrets list --format=json 2>/dev/null")
    if secrets:
        print_finding("Secrets found!")
        for secret in json.loads(secrets):
            print_info(f"  {secret.get('name', 'N/A')}")

    # List buckets
    buckets = run_cmd("gsutil ls 2>/dev/null")
    if buckets:
        print_success(f"GCS Buckets:\n{buckets}")

# ============== AZURE ENUMERATION ==============

def enum_azure():
    """Enumerate Azure environment."""
    print_header("AZURE ENUMERATION")

    headers = {"Metadata": "true"}

    # Instance metadata
    instance = http_get("http://169.254.169.254/metadata/instance?api-version=2021-02-01", headers=headers)
    if instance:
        data = json.loads(instance)
        compute = data.get('compute', {})

        print_success(f"VM Name: {compute.get('name', 'N/A')}")
        print_success(f"Resource Group: {compute.get('resourceGroupName', 'N/A')}")
        print_success(f"Subscription: {compute.get('subscriptionId', 'N/A')}")
        print_success(f"Location: {compute.get('location', 'N/A')}")

        # Tags - important for finding clues!
        tags = compute.get('tags', '')
        if tags:
            print_warning(f"Tags: {tags}")
            # Parse tags for hints
            for tag in tags.split(';'):
                if ':' in tag:
                    key, value = tag.split(':', 1)
                    print_info(f"  {key}: {value}")
                    if 'identity' in key.lower() or 'storage' in key.lower() or 'secret' in key.lower():
                        print_finding(f"Interesting tag: {key}={value}")

        tags_list = compute.get('tagsList', [])
        if tags_list:
            print_warning("Tags List:")
            for tag in tags_list:
                print_info(f"  {tag.get('name')}: {tag.get('value')}")

    # Managed Identity token
    print_info("Checking Managed Identity...")
    token_resp = http_get(
        "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/",
        headers=headers
    )
    if token_resp:
        token_data = json.loads(token_resp)
        print_success(f"Got Management API token")
        print_info(f"Client ID: {token_data.get('client_id', 'N/A')}")

        token = token_data.get('access_token', '')
        decoded = decode_jwt(token)
        if decoded:
            print_info(f"Token OID: {decoded.get('oid', 'N/A')}")
            print_info(f"Token App ID: {decoded.get('appid', 'N/A')}")

            # Check for managed identity resource ID
            xms_mirid = decoded.get('xms_mirid', '')
            if xms_mirid:
                print_success(f"Managed Identity: {xms_mirid}")

def enum_azure_identities():
    """Enumerate all Azure managed identities available to this VM."""
    print_header("AZURE IDENTITY ENUMERATION")

    headers = {"Metadata": "true"}

    # First get instance info to find subscription and resource group
    instance = http_get("http://169.254.169.254/metadata/instance?api-version=2021-02-01", headers=headers)
    if not instance:
        print_error("Could not get instance metadata")
        return

    data = json.loads(instance)
    compute = data.get('compute', {})
    subscription = compute.get('subscriptionId', '')
    rg = compute.get('resourceGroupName', '')

    # Get management token
    mgmt_token_resp = http_get(
        "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/",
        headers=headers
    )
    if not mgmt_token_resp:
        print_error("Could not get management token")
        return

    mgmt_token = json.loads(mgmt_token_resp).get('access_token', '')

    # List managed identities in resource group
    print_info(f"Listing managed identities in {rg}...")
    mi_url = f"https://management.azure.com/subscriptions/{subscription}/resourceGroups/{rg}/providers/Microsoft.ManagedIdentity/userAssignedIdentities?api-version=2023-01-31"
    mi_resp = http_get(mi_url, headers={"Authorization": f"Bearer {mgmt_token}"})

    if mi_resp:
        mi_data = json.loads(mi_resp)
        identities = mi_data.get('value', [])
        print_success(f"Found {len(identities)} managed identities")

        for mi in identities:
            mi_name = mi.get('name', 'N/A')
            mi_client_id = mi.get('properties', {}).get('clientId', 'N/A')
            mi_tags = mi.get('tags', {})

            print_info(f"\n  Identity: {mi_name}")
            print_info(f"  Client ID: {mi_client_id}")
            if mi_tags:
                print_info(f"  Tags: {mi_tags}")

            # Try to get token for this identity
            token_url = f"http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/&client_id={mi_client_id}"
            token_resp = http_get(token_url, headers=headers)
            if token_resp and 'access_token' in token_resp:
                print_success(f"  [!] Can get token for {mi_name}!")

                # Try storage token
                storage_token_url = f"http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://storage.azure.com/&client_id={mi_client_id}"
                storage_resp = http_get(storage_token_url, headers=headers)
                if storage_resp and 'access_token' in storage_resp:
                    print_success(f"  [!] Can get STORAGE token for {mi_name}!")

                # Try Key Vault token
                kv_token_url = f"http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://vault.azure.net&client_id={mi_client_id}"
                kv_resp = http_get(kv_token_url, headers=headers)
                if kv_resp and 'access_token' in kv_resp:
                    print_success(f"  [!] Can get KEY VAULT token for {mi_name}!")

def enum_azure_cli():
    """Enumerate using Azure CLI if available."""
    print_header("AZURE CLI ENUMERATION")

    # Login with managed identity
    login = run_cmd("az login --identity 2>/dev/null")
    if not login:
        print_error("Could not login with managed identity")
        return

    # List resources
    resources = run_cmd("az resource list -o table 2>/dev/null")
    if resources:
        print_success(f"Resources:\n{resources}")

    # List Key Vaults
    kvs = run_cmd("az keyvault list -o table 2>/dev/null")
    if kvs:
        print_finding(f"Key Vaults:\n{kvs}")

    # List storage accounts
    storage = run_cmd("az storage account list -o table 2>/dev/null")
    if storage:
        print_success(f"Storage Accounts:\n{storage}")

# ============== KUBERNETES ENUMERATION ==============

def enum_kubernetes():
    """Enumerate Kubernetes environment."""
    print_header("KUBERNETES ENUMERATION")

    # Check if we're in a pod
    if os.path.exists('/var/run/secrets/kubernetes.io/serviceaccount/token'):
        print_success("Running in Kubernetes pod!")

        # Read service account token
        with open('/var/run/secrets/kubernetes.io/serviceaccount/token', 'r') as f:
            token = f.read().strip()
        print_success("Got service account token")

        # Decode token
        decoded = decode_jwt(token)
        if decoded:
            k8s_info = decoded.get('kubernetes.io', {})
            print_info(f"Namespace: {k8s_info.get('namespace', 'N/A')}")
            print_info(f"Pod: {k8s_info.get('pod', {}).get('name', 'N/A')}")
            print_info(f"Service Account: {k8s_info.get('serviceaccount', {}).get('name', 'N/A')}")

        # Read namespace
        if os.path.exists('/var/run/secrets/kubernetes.io/serviceaccount/namespace'):
            with open('/var/run/secrets/kubernetes.io/serviceaccount/namespace', 'r') as f:
                namespace = f.read().strip()
            print_info(f"Namespace (from file): {namespace}")

        # Check API access
        k8s_host = os.environ.get('KUBERNETES_SERVICE_HOST', 'kubernetes.default.svc')
        k8s_port = os.environ.get('KUBERNETES_SERVICE_PORT', '443')

        # Try to list pods
        api_url = f"https://{k8s_host}:{k8s_port}/api/v1/namespaces/{namespace}/pods"
        resp = http_get(api_url, headers={"Authorization": f"Bearer {token}"})
        if resp and 'items' in resp:
            print_success("Can list pods in namespace!")

        # Try to list secrets
        secrets_url = f"https://{k8s_host}:{k8s_port}/api/v1/namespaces/{namespace}/secrets"
        resp = http_get(secrets_url, headers={"Authorization": f"Bearer {token}"})
        if resp and 'items' in resp:
            print_finding("Can list secrets in namespace!")
            secrets = json.loads(resp).get('items', [])
            for secret in secrets:
                print_info(f"  Secret: {secret.get('metadata', {}).get('name', 'N/A')}")
    else:
        print_info("Not running in Kubernetes pod")

    # Check for kubectl
    kubectl = run_cmd("which kubectl")
    if kubectl:
        print_success("kubectl is available")

        # Try to get current context
        context = run_cmd("kubectl config current-context 2>/dev/null")
        if context:
            print_info(f"Current context: {context}")

        # Try to list namespaces
        namespaces = run_cmd("kubectl get namespaces 2>/dev/null")
        if namespaces:
            print_success(f"Namespaces:\n{namespaces}")

# ============== ENVIRONMENT & FILES ==============

def enum_environment():
    """Enumerate environment variables."""
    print_header("ENVIRONMENT VARIABLES")

    interesting_patterns = [
        'KEY', 'SECRET', 'PASSWORD', 'TOKEN', 'CREDENTIAL', 'API', 'AUTH',
        'AWS', 'AZURE', 'GCP', 'GOOGLE', 'KUBE', 'DOCKER', 'FLAG', 'CTF'
    ]

    for key, value in os.environ.items():
        for pattern in interesting_patterns:
            if pattern in key.upper():
                # Mask potential secrets
                if len(value) > 20 and any(p in key.upper() for p in ['KEY', 'SECRET', 'PASSWORD', 'TOKEN']):
                    print_warning(f"{key}={value[:10]}...{value[-10:]}")
                else:
                    print_warning(f"{key}={value}")
                break

def enum_files():
    """Check for interesting files."""
    print_header("INTERESTING FILES")

    interesting_files = [
        '/etc/passwd',
        '/etc/shadow',
        '/root/.ssh/id_rsa',
        '/root/.ssh/authorized_keys',
        '/home/*/.ssh/id_rsa',
        '/home/*/.bash_history',
        '/root/.bash_history',
        '/var/log/auth.log',
        '~/.aws/credentials',
        '~/.azure/accessTokens.json',
        '~/.config/gcloud/credentials.db',
        '/etc/kubernetes/admin.conf',
        '/root/.kube/config',
    ]

    for filepath in interesting_files:
        expanded = os.path.expanduser(filepath)
        if '*' in expanded:
            import glob
            for f in glob.glob(expanded):
                if os.path.exists(f) and os.access(f, os.R_OK):
                    print_success(f"Readable: {f}")
        elif os.path.exists(expanded):
            if os.access(expanded, os.R_OK):
                print_success(f"Readable: {expanded}")
            else:
                print_info(f"Exists but not readable: {expanded}")

def enum_network():
    """Enumerate network information."""
    print_header("NETWORK INFORMATION")

    # Hostname
    print_info(f"Hostname: {socket.gethostname()}")

    # IP addresses
    ip = run_cmd("hostname -I 2>/dev/null || ip addr show 2>/dev/null | grep 'inet ' | awk '{print $2}'")
    if ip:
        print_info(f"IP Addresses: {ip}")

    # Open ports
    ports = run_cmd("ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null")
    if ports:
        print_info(f"Listening Ports:\n{ports}")

def check_sudo():
    """Check sudo privileges."""
    print_header("PRIVILEGE ESCALATION")

    # Check sudo -l
    sudo_l = run_cmd("sudo -l 2>/dev/null")
    if sudo_l:
        print_warning(f"Sudo privileges:\n{sudo_l}")
        if 'NOPASSWD' in sudo_l:
            print_finding("NOPASSWD sudo found!")

    # Check SUID binaries
    suid = run_cmd("find / -perm -4000 -type f 2>/dev/null | head -20")
    if suid:
        print_info(f"SUID binaries:\n{suid}")

# ============== MAIN ==============

def main():
    print(f"""
{Colors.CYAN}{Colors.BOLD}
   _____ _                 _   _____
  / ____| |               | | |  __ \
 | |    | | ___  _   _  __| | | |__) |___  ___ ___  _ __
 | |    | |/ _ \| | | |/ _` | |  _  // _ \/ __/ _ \| '_ \
 | |____| | (_) | |_| | (_| | | | \ \  __/ (_| (_) | | | |
  \_____|_|\___/ \__,_|\__,_| |_|  \_\___|\___\___/|_| |_|

{Colors.ENDC}
    Cloud Reconnaissance Script - CTF Edition
    """)

    # Basic info
    print_header("BASIC SYSTEM INFO")
    print_info(f"User: {os.getenv('USER', 'unknown')}")
    print_info(f"UID: {os.getuid()}")
    print_info(f"Hostname: {socket.gethostname()}")
    print_info(f"CWD: {os.getcwd()}")

    # Detect cloud and enumerate
    cloud = detect_cloud()

    if cloud == "aws":
        enum_aws()
        enum_aws_cli()
    elif cloud == "gcp":
        enum_gcp()
        enum_gcp_cli()
    elif cloud == "azure":
        enum_azure()
        enum_azure_identities()
        enum_azure_cli()

    # Always check these
    enum_kubernetes()
    enum_environment()
    enum_files()
    enum_network()
    check_sudo()

    print_header("SCAN COMPLETE")
    print_info("Review findings above for potential attack paths!")

if __name__ == "__main__":
    main()
