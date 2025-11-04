#!/usr/bin/env bash
# scan_net_macos.sh (corrigé + rapport simplifié)
# Script de scan réseau automatique pour macOS
# Usage: sudo ./scan_net_macos.sh
# Dépendances: ifconfig, route, python3, nmap, awk, sed, xargs, mkdir, date

set -euo pipefail

# ---------- CONFIG -----------
PORTS="22,80,443,21,23,25,53,110,143,139,445,3306,5432,3389,8080,5900,993,995"
PARALLEL=6
HOST_TIMEOUT="5m"
# ---------- FIN CONFIG -------

# Fonction pour afficher les messages progressifs (remplace la ligne précédente)
print_command() {
  echo -ne "\r\033[K$1"
} 
export -f print_command

# Fonction pour afficher une barre de progression simple
show_progress_spinner() {
  local pid=$1
  local message="$2"
  local spinner=( '⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏' )
  local i=0
  
  while kill -0 $pid 2>/dev/null; do
    echo -ne "\r\033[K${message} ${spinner[$((i % ${#spinner[@]}))]}"
    ((i++))
    sleep 0.1
  done
  echo -ne "\r\033[K${message} ✓\n"
}
export -f show_progress_spinner

# Fonction pour afficher une barre de progression avec pourcentage
show_progress_bar() {
  local current=$1
  local total=$2
  local message="$3"
  local width=30
  local percent=$((current * 100 / total))
  local filled=$((width * current / total))
  
  printf "\r\033[K%s [%-${width}s] %d%%" "$message" "$(printf '=%.0s' $(seq 1 $filled))" "$percent"
  if [ $current -eq $total ]; then
    echo " ✓"
  fi
}
export -f show_progress_bar

TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
OUTDIR="scan_report_${TIMESTAMP}"
mkdir -p "${OUTDIR}"

PING_SWEEP_GREP="${OUTDIR}/ping_sweep.gnmap"
HOSTS_UP_LIST="${OUTDIR}/hosts_up.txt"
ALL_PORTS_GREP="${OUTDIR}/ports_all.gnmap"
TEXT_REPORT="${OUTDIR}/report_${TIMESTAMP}.txt"
SHORT_REPORT="${OUTDIR}/report_${TIMESTAMP}_short.txt"   # rapport simplifié (nouveau)
CSV_REPORT="${OUTDIR}/report_${TIMESTAMP}.csv"
PER_HOST_DIR="${OUTDIR}/per_host"
mkdir -p "${PER_HOST_DIR}"

echo "Début du scan macOS — détection automatique du réseau..."
echo "Sorties dans: ${OUTDIR}"
echo

# Check dependencies
for cmd in ifconfig route python3 nmap awk sed xargs mkdir date; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Erreur : la commande '$cmd' est requise mais introuvable. Installez-la (ex: brew install nmap) puis réessayez." >&2
    exit 2
  fi
done

# 0) Détecter interface
IFACE=$(route get default 2>/dev/null | awk -F': ' '/interface:/{print $2; exit}')
if [ -z "${IFACE}" ]; then
  # fallback : première interface avec une adresse IPv4 non-loopback
  IFACE=$(ifconfig | awk '
    /^[a-zA-Z0-9]/ { iface=$1 }
    /inet / && $2 != "127.0.0.1" { print iface; exit }' | sed 's/://g' || true)
fi

if [ -z "${IFACE}" ]; then
  echo "Impossible de détecter automatiquement l'interface réseau." >&2
  exit 3
fi

# 1) Récupérer IP et netmask (hex) depuis ifconfig
# Exemple de ligne macOS: "inet 193.11.237.65 netmask 0xfffffc00 broadcast 193.11.239.255"
read -r IP_ADDR NETMASK_HEX < <(ifconfig "${IFACE}" | awk '/inet / && $2 != "127.0.0.1" { print $2, $4; exit }' || true)

if [ -z "${IP_ADDR}" ] || [ -z "${NETMASK_HEX}" ]; then
  echo "Impossible de récupérer l'adresse IPv4 ou le netmask sur ${IFACE}." >&2
  exit 4
fi

# 2) Convertir netmask hex en réseau CIDR via python3 (injection directe des variables dans le heredoc)
NETWORK_CIDR=$(python3 - <<PY
import ipaddress
ip = "${IP_ADDR}"
nm_hex = "${NETMASK_HEX}"
# try to parse hex like 0xffffff00
try:
    nm_int = int(nm_hex, 16)
    prefix = bin(nm_int).count("1")
except Exception:
    # fallback: if nm_hex is already a prefix (/24) or dotted decimal, let ip_network handle it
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

# 3) Ping sweep (nmap -sn)
echo "1) Ping-sweep avec nmap -sn sur ${NETWORK} ..."
# Lancer le ping sweep en arrière-plan et afficher la progression
(sudo nmap -sn "${NETWORK}" -oG "${PING_SWEEP_GREP}" >/dev/null) &
ping_pid=$!
show_progress_spinner $ping_pid "   Ping sweep en cours"

awk '/Up$/{print $2}' "${PING_SWEEP_GREP}" | sort -u > "${HOSTS_UP_LIST}" || true
NUM_HOSTS=$(wc -l < "${HOSTS_UP_LIST}" | tr -d ' ')
echo "Hôtes trouvés up : ${NUM_HOSTS}"
if [ "${NUM_HOSTS}" -eq 0 ]; then
  echo "Aucun hôte up trouvé. Génération d'un rapport minimal."
  {
    echo "Rapport de scan - ${TIMESTAMP}"
    echo "Interface détectée: ${IFACE}"
    echo "Adresse locale     : ${IP_ADDR}"
    echo "Réseau scanné      : ${NETWORK}"
    echo "Ports scannés      : ${PORTS}"
    echo "Nombre d'hôtes up  : 0"
  } > "${TEXT_REPORT}"
  # créer aussi un fichier simplifié vide
  echo "Rapport simplifié (aucun host up)" > "${SHORT_REPORT}"
  exit 0
fi

echo

# 4) Scan des ports usuels sur chaque host (parallélisé)
echo "2) Scan des ports usuels (${PORTS}) sur chaque host (parallèle x${PARALLEL})..."

export PORTS PER_HOST_DIR ALL_PORTS_GREP HOST_TIMEOUT

scan_one() {
  ip="$1"
  out_gnmap="${PER_HOST_DIR}/${ip}.gnmap"
  out_nmap="${PER_HOST_DIR}/${ip}.nmap"
  out_vuln="${PER_HOST_DIR}/${ip}_vulners.txt"
  # -sS : SYN scan (nécessite root), -Pn : skip host discovery, -sV : versions
  # --script vulners : détection des vulnérabilités
  # print_command "sudo nmap -sS -Pn -p "${PORTS}" -sV --script vulners --script-args mincvss=5.0 --host-timeout "${HOST_TIMEOUT}" "${ip}" -oG "${out_gnmap}" -oN "${out_nmap}" >/dev/null 2>&1 || true"
  sudo nmap -sS -Pn -p "${PORTS}" -sV --script vulners --script-args mincvss=5.0 --host-timeout "${HOST_TIMEOUT}" "${ip}" -oG "${out_gnmap}" -oN "${out_nmap}" > "${out_vuln}" 2>&1 || true
  if [ -s "${out_gnmap}" ]; then
    cat "${out_gnmap}" >> "${ALL_PORTS_GREP}"
  fi
}
export -f scan_one

# Scan avec suivi de progression
{
  TOTAL_HOSTS=$(wc -l < "${HOSTS_UP_LIST}" | tr -d ' ')
  SCANNED=0
  
  while IFS= read -r ip; do
    ((SCANNED++))
    show_progress_bar $SCANNED $TOTAL_HOSTS "   Scan en cours"
    scan_one "$ip"
  done < "${HOSTS_UP_LIST}"
  
  # Afficher 100% une fois terminé
  show_progress_bar $TOTAL_HOSTS $TOTAL_HOSTS "   Scan en cours"
} &

scan_pid=$!
wait $scan_pid

echo

# 5) Génération du rapport texte lisible, rapport simplifié et CSV
echo "3) Génération du rapport texte complet, simplifié et CSV..."

{
  echo "Rapport de scan - ${TIMESTAMP}"
  echo "Interface détectée: ${IFACE}"
  echo "Adresse locale     : ${IP_ADDR}"
  echo "Réseau scanné      : ${NETWORK}"
  echo "Ports scannés      : ${PORTS}"
  echo "Nombre d'hôtes up  : ${NUM_HOSTS}"
  echo "----------------------------------------"
  echo
} > "${TEXT_REPORT}"

# En-têtes pour rapport simplifié
{
  echo "Rapport simplifié - seuls les hosts avec ports ouverts"
  echo "Généré: ${TIMESTAMP}"
  echo "Réseau: ${NETWORK}"
  echo "Ports scannés: ${PORTS}"
  echo "----------------------------------------"
  echo
} > "${SHORT_REPORT}"

echo "ip,open_ports,services_with_versions" > "${CSV_REPORT}"

# Parcourir chaque fichier greppable par host et extraire les ports ouverts
for gn in "${PER_HOST_DIR}"/*.gnmap; do
  [ -e "$gn" ] || continue
  ip=$(awk -F' ' '/Host: /{print $2; exit}' "${gn}" || true)
  if [ -z "${ip}" ]; then
    continue
  fi
  
  # Vérifier si le fichier vulners existe
  vuln_file="${PER_HOST_DIR}/${ip}_vulners.txt"
  ports_field=$(awk -F'Ports: ' '{if ($2) print $2}' "${gn}" | tr -d '\r\n')
  IFS=',' read -r -a port_entries <<< "${ports_field}"
  open_ports_list=""
  services_list=""
  services_with_versions=""
  
  for pe in "${port_entries[@]}"; do
    if echo "${pe}" | grep -q "/open/"; then
      portnum=$(echo "${pe}" | awk -F'/' '{print $1}')
      svc=$(echo "${pe}" | awk -F'/' '{print $5}')
      if [ -z "${svc}" ]; then
        svc=$(echo "${pe}" | awk -F'/' '{print $3}')
      fi
      
      # Extraire la version depuis le .gnmap (6ème champ séparé par /)
      version=$(echo "${pe}" | awk -F'/' '{print $7}' | sed 's/^ *//;s/ *$//')
      
      if [ -z "${open_ports_list}" ]; then
        open_ports_list="${portnum}"
        services_list="${portnum}:${svc}"
        if [ -n "${version}" ]; then
          services_with_versions="${portnum}:${svc}:${version}"
        else
          services_with_versions="${portnum}:${svc}"
        fi
      else
        open_ports_list="${open_ports_list};${portnum}"
        services_list="${services_list};${portnum}:${svc}"
        if [ -n "${version}" ]; then
          services_with_versions="${services_with_versions};${portnum}:${svc}:${version}"
        else
          services_with_versions="${services_with_versions};${portnum}:${svc}"
        fi
      fi
    fi
  done

  # Écrire la section complète dans le rapport texte (même si aucun port ouvert)
  {
    echo "Host: ${ip}"
    if [ -z "${open_ports_list}" ]; then
      echo "  Aucun port ouvert parmi la liste scannée."
    else
      echo "  Services détectés:"
      IFS=';' read -r -a versions_array <<< "${services_with_versions}"
      for ver in "${versions_array[@]}"; do
        echo "    - ${ver}"
        
        # Extraire le port pour chercher les vulnérabilités associées
        port=$(echo "$ver" | cut -d':' -f1 | xargs)  # xargs pour trimmer les espaces
        
        # Chercher les vulnérabilités pour ce port dans le fichier vulners
        if [ -f "${vuln_file}" ] && [ -n "$port" ]; then
          # Chercher les CVEs pour ce port : extraction de la section port jusqu'à première ligne non-indentée (^[^|])
          vulns=$(sed -n "/^${port}\/tcp/,/^[^|]/p" "${vuln_file}" 2>/dev/null | grep -E "^\|.*[A-Z0-9-]+" | grep -E "[0-9]\.[0-9]" | grep -v "cpe:" | head -10 || true)
          if [ -n "$vulns" ]; then
            echo "      ⚠️ Vulnérabilités:"
            echo "$vulns" | sed 's/^/        /' || true
          fi
        fi
      done
    fi
    
    echo "  Fichier détail: ${PER_HOST_DIR}/${ip}.nmap"
    echo "----------------------------------------"
  } >> "${TEXT_REPORT}"

  # Ajouter au CSV
  echo "${ip},\"${open_ports_list}\",\"${services_with_versions}\"" >> "${CSV_REPORT}"

  # Si l'hôte a au moins un port ouvert, l'ajouter aussi au rapport simplifié
  if [ -n "${open_ports_list}" ]; then
    {
      echo "Host: ${ip}"
      echo "  Services détectés:"
      IFS=';' read -r -a versions_array <<< "${services_with_versions}"
      for ver in "${versions_array[@]}"; do
        echo "    - ${ver}"
        
        # Extraire le port pour chercher les vulnérabilités associées
        port=$(echo "$ver" | cut -d':' -f1 | xargs)  # xargs pour trimmer les espaces
        
        # Chercher les vulnérabilités pour ce port dans le fichier vulners
        if [ -f "${vuln_file}" ] && [ -n "$port" ]; then
          # Chercher les CVEs pour ce port : extraction de la section port jusqu'à première ligne non-indentée (^[^|])
          vulns=$(sed -n "/^${port}\/tcp/,/^[^|]/p" "${vuln_file}" 2>/dev/null | grep -E "^\|.*[A-Z0-9-]+" | grep -E "[0-9]\.[0-9]" | grep -v "cpe:" | head -10 || true)
          if [ -n "$vulns" ]; then
            echo "      ⚠️ Vulnérabilités:"
            echo "$vulns" | sed 's/^/        /' || true
          fi
        fi
      done
    } >> "${SHORT_REPORT}"
  fi
done

echo
echo "Rapport complet : ${TEXT_REPORT}"
echo "Rapport simplifié : ${SHORT_REPORT}"
echo "Rapport CSV   : ${CSV_REPORT}"
echo "Détails par host dans : ${PER_HOST_DIR}"
echo
echo "Opération terminée."
