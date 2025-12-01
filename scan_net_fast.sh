#!/usr/bin/env bash
# scan_net_fast.sh - Scan réseau ultra-rapide avec masscan (uniquement)
# Script de scan réseau optimisé pour macOS
# Usage: sudo ./scan_net_fast.sh [--verbose]
# Dépendances: masscan, nmap (pour vulners.nse), awk, sed, xargs, mkdir, date

set -euo pipefail

# ---------- CONFIG -----------
PORTS="22,80,443,21,23,25,53,110,143,139,445,3306,5432,3389,8080,5900,993,995"
MASSCAN_RATE=100000          # Paquets/seconde pour masscan
PARALLEL=6                 # Nombre de scans nmap parallèles
NMAP_TIMEOUT="2m"          # Timeout par host
USE_VULNERS=true           # Inclure scan vulners
VERBOSE=false              # Afficher les commandes
# ---------- FIN CONFIG -------

# Codes couleur ANSI
C_RESET='\033[0m'
C_BOLD='\033[1m'
C_RED='\033[0;31m'
C_GREEN='\033[0;32m'
C_YELLOW='\033[0;33m'
C_BLUE='\033[0;34m'
C_MAGENTA='\033[0;35m'
C_CYAN='\033[0;36m'
C_WHITE='\033[0;37m'

# Parser les arguments
for arg in "$@"; do
  case $arg in
    --verbose|-v)
      VERBOSE=true
      shift
      ;;
  esac
done

TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
OUTDIR="scan_report_${TIMESTAMP}"
mkdir -p "${OUTDIR}/per_host"

echo "Début du scan macOS — détection automatique du réseau..."
echo "Sorties dans: ${OUTDIR}"
echo

# Vérifier les dépendances
for cmd in ifconfig route python3 masscan nmap awk sed xargs mkdir date; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Erreur : la commande '$cmd' est requise mais introuvable." >&2
    exit 2
  fi
done

# 0) Détecter interface
IFACE=$(route get default 2>/dev/null | awk -F': ' '/interface:/{print $2; exit}')
if [ -z "${IFACE}" ]; then
  # fallback : première interface avec une adresse IPv4 non-loopback
  IFACE=$(ifconfig | awk '
    /^[a-zA-Z0-9]/ { iface=$1 }
    /inet / && $2 != "127.0.0.1" { print iface; exit }
  ')
fi

if [ -z "${IFACE}" ]; then
  echo "Impossible de détecter automatiquement l'interface réseau." >&2
  exit 3
fi

# 1) Récupérer IP et netmask (hex) depuis ifconfig
read -r IP_ADDR NETMASK_HEX < <(ifconfig "${IFACE}" | awk '/inet / && $2 != "127.0.0.1" { print $2, $4; exit }' || true)

if [ -z "${IP_ADDR}" ] || [ -z "${NETMASK_HEX}" ]; then
  echo "Impossible de récupérer l'adresse IPv4 ou le netmask sur ${IFACE}." >&2
  exit 4
fi

# 2) Convertir netmask hex en réseau CIDR via python3
NETWORK_CIDR=$(python3 - <<PY
import ipaddress
ip = "${IP_ADDR}"
nm_hex = "${NETMASK_HEX}"
try:
    nm_int = int(nm_hex, 16)
    prefix = bin(nm_int).count("1")
except Exception:
    try:
        net = ipaddress.ip_network(f"{ip}/{nm_hex}", strict=False)
        print(net.with_prefixlen)
        raise SystemExit(0)
    except Exception:
        prefix = 24
net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
print(net.with_prefixlen)
PY
)

if [ -z "${NETWORK_CIDR}" ]; then
  echo "Échec du calcul du réseau CIDR à partir de ${IP_ADDR} ${NETMASK_HEX}." >&2
  exit 5
fi

echo "Interface détectée : ${IFACE}"
echo "Adresse locale     : ${IP_ADDR} (netmask ${NETMASK_HEX})"
echo "Réseau calculé     : ${NETWORK_CIDR}"
echo

NETWORK="${NETWORK_CIDR}"

# Fichiers de sortie
MASSCAN_RESULTS="${OUTDIR}/masscan_results.gnmap"
HOSTS_UP_LIST="${OUTDIR}/hosts_up.txt"
ALL_PORTS_GREP="${OUTDIR}/ports_all.gnmap"
TEXT_REPORT="${OUTDIR}/report_${TIMESTAMP}.txt"
SHORT_REPORT="${OUTDIR}/report_${TIMESTAMP}_short.txt"
CSV_REPORT="${OUTDIR}/report_${TIMESTAMP}.csv"
PER_HOST_DIR="${OUTDIR}/per_host"

echo

# ============================================================================
# PHASE 1: SCAN MASSCAN (détecte les hôtes + ports ouverts)
# ============================================================================
echo "1) Scan MASSCAN sur ${NETWORK} ..."
echo "   Rate: ${MASSCAN_RATE} paquets/sec"
echo "   Ports: ${PORTS}"

# Lancer masscan en arrière-plan
if [ "$VERBOSE" = true ]; then
  echo -e "${C_CYAN}${C_BOLD}[CMD]${C_RESET} ${C_YELLOW}masscan${C_RESET} ${NETWORK} ${C_MAGENTA}-p${PORTS}${C_RESET} ${C_MAGENTA}--rate=${MASSCAN_RATE}${C_RESET} ${C_MAGENTA}-oG${C_RESET} ${MASSCAN_RESULTS}"
fi
(sudo masscan "${NETWORK}" -p"${PORTS}" --rate="${MASSCAN_RATE}" -oG "${MASSCAN_RESULTS}" 2>/dev/null || true) &
masscan_pid=$!

# Spinner
spinner=( '⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏' )
spinner_idx=0
while kill -0 $masscan_pid 2>/dev/null; do
  echo -ne "\r   Scan en cours ${spinner[$((spinner_idx % ${#spinner[@]}))]}"
  ((spinner_idx++))
  sleep 0.1
done
echo -ne "\r   Scan en cours ✓\n"

# Attendre un peu que le fichier soit écrit complètement
sleep 1

if [ ! -s "${MASSCAN_RESULTS}" ]; then
  echo "Erreur : masscan n'a trouvé aucun hôte!"
  echo "Vérifiez que :"
  echo "  1. Le réseau '${NETWORK}' est correct"
  echo "  2. Les hôtes répondent sur les ports scannés: ${PORTS}"
  echo "  3. Masscan est en exécution correcte"
  exit 1
fi

# Extraire les hôtes uniques (format masscan: "Host: 192.168.0.1 ()")
HOSTS_UP=$(grep "Host:" "${MASSCAN_RESULTS}" | sed 's/.*Host: //' | awk '{print $1}' | sort -u)
NUM_HOSTS=$(echo "$HOSTS_UP" | wc -l | tr -d ' ')

echo "Hôtes trouvés : ${NUM_HOSTS}"

# Sauvegarder la liste des hôtes
echo "$HOSTS_UP" > "${HOSTS_UP_LIST}"

echo

# ============================================================================
# PHASE 2: SCAN NMAP avec service detection + vulners (optionnel)
# ============================================================================
if [ "$USE_VULNERS" = true ]; then
  echo "2) Détection des versions et vulnérabilités avec nmap"
  echo "   Nombre de hosts à scanner: $NUM_HOSTS"
  echo
  
  # Scanner les hosts (simple boucle)
  HOST_COUNT=0
  while IFS= read -r host; do
    ((HOST_COUNT++))
    
    # Extraire uniquement les ports ouverts pour ce host depuis masscan
    host_ports=$(grep "Host: $host " "${MASSCAN_RESULTS}" 2>/dev/null | sed 's/.*Ports: //' | cut -d/ -f1 | sort -n | tr '\n' ',' | sed 's/,$//')
    
    if [ -z "$host_ports" ]; then
      echo -ne "\r   Nmap scan [$HOST_COUNT/$NUM_HOSTS] sur $host... ⚠ Aucun port trouvé\n"
      continue
    fi
    
    echo -ne "\r   Nmap scan [$HOST_COUNT/$NUM_HOSTS] sur $host (ports: $host_ports)...                                                        "
    
    out_nmap="${OUTDIR}/per_host/${host}.nmap"
    out_gnmap="${OUTDIR}/per_host/${host}.gnmap"
    
    # Nmap avec service detection + vulners UNIQUEMENT sur les ports trouvés par masscan
    if [ "$VERBOSE" = true ]; then
      echo ""
      echo -e "${C_CYAN}${C_BOLD}[CMD]${C_RESET} ${C_YELLOW}nmap${C_RESET} ${C_MAGENTA}-sV --script vulners --script-args mincvss=5.0${C_RESET} ${C_MAGENTA}-p${host_ports}${C_RESET} ${C_MAGENTA}--host-timeout=${NMAP_TIMEOUT}${C_RESET} ${C_MAGENTA}-oN${C_RESET} $out_nmap ${C_MAGENTA}-oG${C_RESET} $out_gnmap ${C_GREEN}$host${C_RESET}"
      sudo nmap -sV --script vulners --script-args mincvss=5.0 \
        -p"${host_ports}" \
        --host-timeout="${NMAP_TIMEOUT}" \
        -oN "$out_nmap" \
        -oG "$out_gnmap" \
        "$host" || true
    else
      sudo nmap -sV --script vulners --script-args mincvss=5.0 \
        -p"${host_ports}" \
        --host-timeout="${NMAP_TIMEOUT}" \
        -oN "$out_nmap" \
        -oG "$out_gnmap" \
        "$host" >/dev/null 2>&1 || true
    fi
  done < "${HOSTS_UP_LIST}"
  
  echo -e "\r   Nmap scan terminé ✓                                                              "
  echo
else
  echo "2) Scan Nmap ignoré (USE_VULNERS=false)"
  echo
fi

echo

# ============================================================================
# PHASE 3: GÉNÉRATION DES RAPPORTS
# ============================================================================
echo "3) Génération des rapports..."
echo

# Désactiver temporairement le mode strict pour la génération des rapports
set +euo pipefail

# Rapport CSV simple (format masscan)
{
  echo "ip,ports,status"
  grep "Host:" "${MASSCAN_RESULTS}" | while read -r line; do
    host=$(echo "$line" | sed 's/.*Host: //' | awk '{print $1}')
    ports=$(echo "$line" | sed 's/.*Ports: //' | cut -d/ -f1)
    echo "$host,$ports,up"
  done | sort -u
} > "${CSV_REPORT}"

# Rapport simplifié
{
  echo "╔════════════════════════════════════════════════════════════════╗"
  echo "║                     Rapport de Scan Réseau                     ║"
  echo "╚════════════════════════════════════════════════════════════════╝"
  echo
  echo "Réseau scanné       : ${NETWORK}"
  echo "Timestamp           : ${TIMESTAMP}"
  echo "Nombre d'hôtes trouvés : ${NUM_HOSTS}"
  echo "Outil utilisé       : masscan"
  echo
  echo "════════════════════════════════════════════════════════════════"
  echo
  
  while IFS= read -r host; do
    if [ -z "$host" ]; then
      continue
    fi
    
    echo "Host: $host"
    
    # Extraire les ports ouverts pour cet host (format masscan: "Ports: 53/open/tcp//...")
    ports=$(grep "Host: $host " "${MASSCAN_RESULTS}" 2>/dev/null | sed 's/.*Ports: //' | cut -d/ -f1 | sort -n | tr '\n' ',' | sed 's/,$//')
    echo "  Open ports: $ports"
    
    # Si fichier nmap existe, afficher les services avec leurs vulnérabilités
    nmap_file="${OUTDIR}/per_host/${host}.nmap"
    if [ -f "$nmap_file" ]; then
      echo "  Services:"
      grep "^[0-9].*open" "$nmap_file" 2>/dev/null | while read -r line; do
        port=$(echo "$line" | awk '{print $1}' | cut -d/ -f1)
        service=$(echo "$line" | awk '{print $3}')
        # Extraire la version complète (tout ce qui suit le service jusqu'à la fin de ligne)
        version=$(echo "$line" | awk '{for(i=4;i<=NF;i++) printf "%s ", $i}' | sed 's/[[:space:]]*$//')
        
        if [ -n "$version" ]; then
          echo "    - Port $port: $service ($version)"
        else
          echo "    - Port $port: $service"
        fi
        
        # Extraire les vulnérabilités pour ce port spécifique
        port_vulns=$(awk -v p="$port" '
          /^[0-9]+\/tcp/ && $1 ~ "^" p "/" {in_port=1; next}
          /^[0-9]+\/tcp/ && $1 !~ "^" p "/" {in_port=0}
          in_port && /vulners:/ {getline; while ($0 ~ /^\|/) {print; getline}}
        ' "$nmap_file" 2>/dev/null | grep "CNVD\|CVE" | head -3)
        
        if [ -n "$port_vulns" ]; then
          echo "$port_vulns" | while read -r vuln; do
            echo "      └─ $vuln"
          done
        fi
      done
    fi
    echo
  done <<< "$HOSTS_UP"
} > "${SHORT_REPORT}"

# Réactiver le mode strict
set -euo pipefail
echo

echo "Rapport simplifié généré: ${SHORT_REPORT}"
echo "Rapport CSV généré: ${CSV_REPORT}"

echo
echo "════════════════════════════════════════════════════════════════"
echo "Scan terminé avec succès! ⚡"
echo "────────────────────────────────────────────────────────────────"
echo "Fichiers générés:"
echo "  • Rapport simplifié    : ${SHORT_REPORT}"
echo "  • CSV                  : ${CSV_REPORT}"
echo "  • Résultats masscan    : ${MASSCAN_RESULTS}"
echo "  • Détails par host     : ${OUTDIR}/per_host/"
echo "  • Hosts trouvés        : ${HOSTS_UP_LIST}"
echo "════════════════════════════════════════════════════════════════"
echo

