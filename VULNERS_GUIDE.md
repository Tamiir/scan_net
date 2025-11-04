# Installation et Utilisation du Script Vulners pour Nmap

## 📋 Résumé

Le script `vulners.nse` est un script NSE (Nmap Scripting Engine) qui détecte automatiquement les vulnérabilités connues (CVE) pour les services et versions identifiées par nmap en utilisant l'API Vulners.

## 🚀 Installation

J'ai déjà installé le script pour toi. Il se trouve maintenant dans :
```
/opt/homebrew/share/nmap/scripts/vulners.nse
```

### Vérifier l'installation
```bash
ls -la /opt/homebrew/share/nmap/scripts/vulners.nse
```

## 💻 Utilisation

### Commande simple (affiche toutes les vulnérabilités)
```bash
nmap -sV --script vulners <target>
```

### Commande avec filtrage CVSS minimum
```bash
# Ne montre que les vulnérabilités avec CVSS >= 7.0
nmap -sV --script vulners --script-args mincvss=7.0 <target>
```

### Exemples concrets
```bash
# Scanner l'IP 192.168.0.1
sudo nmap -sV --script vulners 192.168.0.1

# Scanner un réseau entier avec CVSS >= 5.0
sudo nmap -sV --script vulners --script-args mincvss=5.0 192.168.0.0/24

# Scanner des ports spécifiques
sudo nmap -sV --script vulners -p 22,80,443 192.168.0.1
```

## 📊 Exemple de sortie

```
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 7.4 (protocol 2.0)
| vulners:
|   cpe:/a:openbsd:openssh:7.4:
|     CVE-2018-15473  5.3  https://vulners.com/cve/CVE-2018-15473
|     CVE-2017-1000112 7.8  https://vulners.com/cve/CVE-2017-1000112
|_    CVE-2016-10708  4.3  https://vulners.com/cve/CVE-2016-10708

80/tcp open  http    Apache httpd 2.4.6 (CentOS)
| vulners:
|   cpe:/a:apache:http_server:2.4.6:
|     CVE-2019-0211   7.8  https://vulners.com/cve/CVE-2019-0211
|     CVE-2019-0220   7.5  https://vulners.com/cve/CVE-2019-0220
|_    CVE-2018-1312   6.8  https://vulners.com/cve/CVE-2018-1312
```

## ⚙️ Options disponibles

| Option | Description |
|--------|-------------|
| `-sV` | Détection de version (obligatoire pour vulners) |
| `--script vulners` | Exécute le script vulners |
| `--script-args mincvss=<score>` | Filtre par score CVSS minimum (0-10) |
| `-p <ports>` | Spécifie les ports à scanner |

## 🔍 Comment ça fonctionne

1. **Détection de version** : Nmap identifie les services et versions avec `-sV`
2. **Extraction CPE** : Nmap extrait les CPE (Common Platform Enumeration) de chaque service
3. **Requête API** : Le script Vulners interroge l'API de vulners.com
4. **Affichage CVE** : Les CVE correspondantes sont affichées avec leur score CVSS

## ⚠️ Points importants

- **Connectivité réseau requise** : Le script interroge vulners.com en ligne
- **Confidentiel** : Seuls le nom du logiciel et la version sont envoyés à l'API
- **Gratuit** : Pas de clé API nécessaire
- **Performance** : Ajoute du temps de scan (quelques secondes par port)
- **Exploits marqués** : Les exploits connus sont marqués avec `*EXPLOIT*`

## 🔗 Intégration avec ton script scan_net_auto.sh

Tu peux modifier ton script pour intégrer vulners en changeant la commande nmap :

```bash
# Au lieu de :
sudo nmap -sS -Pn -p "${PORTS}" -sV --host-timeout "${HOST_TIMEOUT}" "${ip}" -oG "${out_gnmap}" -oN "${out_nmap}"

# Tu peux ajouter :
sudo nmap -sS -Pn -p "${PORTS}" -sV --script vulners --script-args mincvss=5.0 --host-timeout "${HOST_TIMEOUT}" "${ip}" -oG "${out_gnmap}" -oN "${out_nmap}"
```

## 📚 Documentation officielle

- Vulners.com : https://vulners.com
- Nmap NSE : https://nmap.org/book/nse.html
