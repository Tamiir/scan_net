# Scan Network Fast

Script de scan réseau pour macOS (adaptable facilement à Linux) utilisant **masscan** pour la découverte et **nmap** pour l'analyse détaillée des services et vulnérabilités.

## Description

Ce projet fournit un script bash optimisé pour scanner rapidement des réseaux entiers et identifier les services vulnérables. Il combine la vitesse de **masscan** (jusqu'à 100 000 paquets/sec) avec la précision de **nmap** et son script **vulners.nse** pour la détection de CVEs.

### Caractéristiques principales

- **Ultra-rapide** : Utilise masscan pour la découverte des hôtes
- **Intelligent** : Nmap ne scanne que les ports trouvés ouverts par masscan
- **Détection de vulnérabilités** : Intégration du script vulners.nse pour identifier les CVEs (score CVSS ≥ 5.0)
- **Rapports détaillés** : Génération automatique de rapports texte et CSV
- **Mode verbose coloré** : Affichage des commandes avec coloration syntaxique
- **Détection automatique** : Configuration réseau détectée automatiquement (interface, IP, CIDR)

## Prérequis

### Outils requis

```bash
# Installation via Homebrew (macOS)
brew install masscan nmap python3

# Vérification des installations
masscan --version
nmap --version
python3 --version
```

### Script vulners.nse

Le script télécharge et installe automatiquement `vulners.nse` si nécessaire dans `/opt/homebrew/share/nmap/scripts/`.

## Installation

```bash
# Cloner le dépôt
git clone <repository-url>
cd scan_net

# Rendre le script exécutable
chmod +x scan_net_fast.sh

# Lancer un scan (nécessite sudo)
sudo ./scan_net_fast.sh
```

## Utilisation

### Scan basique

```bash
sudo ./scan_net_fast.sh
```

Le script détecte automatiquement votre réseau local et lance le scan.

### Mode verbose

```bash
sudo ./scan_net_fast.sh --verbose
# ou
sudo ./scan_net_fast.sh -v
```

Affiche les commandes exécutées avec coloration syntaxique pour faciliter le débogage.

### Configuration

Vous pouvez modifier les paramètres dans l'en-tête du script :

```bash
PORTS="22,80,443,21,23,25,53,110,143,139,445,3306,5432,3389,8080,5900,993,995"
MASSCAN_RATE=100000      # Paquets/seconde (ajuster selon votre réseau)
NMAP_TIMEOUT="2m"        # Timeout par host
USE_VULNERS=true         # Activer/désactiver la détection de vulnérabilités
```

## Sorties générées

Pour chaque scan, un dossier `scan_report_YYYYMMDD_HHMMSS/` est créé contenant :

### Fichiers principaux

- **`report_YYYYMMDD_HHMMSS_short.txt`** : Rapport formaté lisible
  - Liste des hôtes trouvés
  - Ports ouverts par hôte
  - Services et versions détectées
  - Vulnérabilités (CVE/CNVD) par service

- **`report_YYYYMMDD_HHMMSS.csv`** : Export CSV pour analyse
  - Format : `ip,ports,status`

### Fichiers de données

- **`masscan_results.gnmap`** : Résultats bruts de masscan
- **`hosts_up.txt`** : Liste des IPs actives
- **`per_host/`** : Dossier contenant les scans détaillés nmap par hôte
  - `<IP>.nmap` : Format lisible
  - `<IP>.gnmap` : Format grep

### Exemple de rapport

```
╔════════════════════════════════════════════════════════════════╗
║                     Rapport de Scan Réseau                     ║
╚════════════════════════════════════════════════════════════════╝

Réseau scanné       : 192.168.0.0/24
Timestamp           : 20251203_143022
Nombre d'hôtes trouvés : 12
Outil utilisé       : masscan

════════════════════════════════════════════════════════════════

Host: 192.168.0.1
  Open ports: 22,53,80
  Services:
    - Port 22: ssh (OpenSSH 8.9p1 Ubuntu)
      └─ CVE-2021-41617 7.0 https://vulners.com/cve/CVE-2021-41617
    - Port 53: domain (dnsmasq 2.86)
    - Port 80: http (nginx 1.21.6)
      └─ CVE-2021-23017 7.5 https://vulners.com/cve/CVE-2021-23017

Host: 192.168.0.15
  Open ports: 443,3306
  Services:
    - Port 443: https (Apache httpd 2.4.52)
    - Port 3306: mysql (MySQL 8.0.28)
```

## Architecture

### Phase 1 : Découverte rapide (Masscan)

```bash
masscan <NETWORK> -p<PORTS> --rate=100000 -oG masscan_results.gnmap
```

- Scanne l'ensemble du réseau à haute vitesse
- Identifie les hôtes actifs et leurs ports ouverts
- Génère un fichier `.gnmap` pour parsing

### Phase 2 : Analyse détaillée (Nmap)

```bash
nmap -sV --script vulners --script-args mincvss=5.0 -p<PORTS_OUVERTS> <HOST>
```

- Pour chaque hôte trouvé par masscan
- Scanne **uniquement** les ports identifiés comme ouverts
- Détecte les versions des services
- Recherche les vulnérabilités connues (CVE score ≥ 5.0)

### Phase 3 : Génération des rapports

- Parse les résultats de masscan et nmap
- Extrait les informations pertinentes (services, versions, CVEs)
- Génère les rapports texte et CSV
- Organise les données par hôte

## 🎨 Mode Verbose

Le mode verbose utilise des couleurs ANSI pour améliorer la lisibilité :

- 🔵 **Cyan** : Tag `[CMD]`
- 🟡 **Jaune** : Nom de la commande
- 🟣 **Magenta** : Options et paramètres
- 🟢 **Vert** : Adresses IP/réseaux cibles
- ⚪ **Blanc** : Chemins de fichiers

Exemple :
```
[CMD] masscan 192.168.0.0/24 -p22,80,443 --rate=100000 -oG masscan_results.gnmap
[CMD] nmap -sV --script vulners -p22,80 192.168.0.1
```

## ⚙️ Optimisation des performances

### Ajustement du rate masscan

```bash
MASSCAN_RATE=100000  # Valeur par défaut

# Pour réseaux lents ou instables
MASSCAN_RATE=10000

# Pour réseaux locaux rapides
MASSCAN_RATE=500000
```

**Attention** : Un rate trop élevé peut :
- Déclencher des alarmes IDS/IPS
- Causer des pertes de paquets
- Donner des résultats incomplets

### Timeout nmap

```bash
NMAP_TIMEOUT="2m"    # Par défaut

# Pour réseaux lents
NMAP_TIMEOUT="5m"

# Pour scans rapides
NMAP_TIMEOUT="1m"
```

## Documentation complémentaire

- **[VULNERS_GUIDE.md](VULNERS_GUIDE.md)** : Configuration du script vulners.nse

## Considérations de sécurité

### Autorisations

- **Utilisation éthique uniquement** : Ne scannez que les réseaux que vous êtes autorisé à tester
- **Permissions requises** : Le script nécessite `sudo` pour les scans réseau
- **Conformité légale** : Assurez-vous d'avoir les autorisations nécessaires avant tout scan

### Bonnes pratiques

1. **Réseaux de test** : Privilégiez vos propres réseaux pour les tests
2. **Rate adapté** : Ajustez `MASSCAN_RATE` pour éviter la surcharge réseau
3. **Heures creuses** : Lancez les scans pendant les périodes de faible activité
4. **Logs** : Conservez les rapports pour audit et traçabilité

## Contribution

Les contributions sont les bienvenues ! N'hésitez pas à :

1. Fork le projet
2. Créer une branche (`git checkout -b feature/amelioration`)
3. Commit vos changements (`git commit -am 'Ajout fonctionnalité'`)
4. Push vers la branche (`git push origin feature/amelioration`)
5. Ouvrir une Pull Request

## Licence

Ce projet est fourni à des fins éducatives et de test de sécurité autorisé uniquement.

---

**Disclaimer** : L'utilisation de cet outil doit respecter les lois en vigueur. Les auteurs ne sont pas responsables de toute utilisation abusive ou illégale.
