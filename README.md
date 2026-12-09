# SurfaceScan

Scanner de surface d'attaque pour PME. On saisit un nom de domaine et l'outil analyse :

| Module | Contrôles |
|---|---|
| Sous-domaines | Certificate Transparency (crt.sh) + subfinder, résolution DNS, sous-domaines sensibles (dev, admin, cpanel…), CNAME orphelins (risque de *subdomain takeover*), IP internes publiées |
| Ports | Connexion TCP sur ~35 services à risque (RDP, SMB, bases de données, Redis, Elasticsearch…), bannières SSH/FTP. **Domaines vérifiés uniquement** |
| En-têtes HTTP | HSTS, CSP, anti-clickjacking, nosniff, Referrer-Policy, fuite de version (Server / X-Powered-By), PHP en fin de vie, cookies sans Secure/HttpOnly |
| TLS | Validité du certificat, expiration, TLS 1.0/1.1 acceptés, TLS 1.3, redirection HTTP → HTTPS |
| E-mail | SPF (absent, +all, ?all, doublons, > 10 lookups), DMARC (absent, p=none, rua, pct), DKIM sur des sélecteurs courants |
| CMS | WordPress / Joomla / Drupal : version, comparaison avec la dernière version WordPress, CVE massivement exploitées, branches en fin de vie, xmlrpc et énumération des utilisateurs, extensions visibles |

Le résultat est un score sur 100, une note de A à F et un rapport PDF en français. Le PDF contient une synthèse pour la direction, un plan d'action, le détail des constats, l'inventaire des actifs et la méthodologie.

## Stack

FastAPI · Celery + Redis · Postgres · React (Vite) · ReportLab. Le moteur PDF et le scoring viennent du AI Security Toolkit.

## Démarrage

```bash
cp .env.example .env
docker compose up --build
# http://localhost:8080  (port réglable avec WEB_PORT)
```

Une seule image (`Dockerfile` à la racine) contient le front compilé, l'API et le worker. FastAPI sert le front : pas de nginx, pas de CORS.

## Mise en ligne (Render)

1. Sur render.com : **New → Blueprint**, puis choisir ce repo. Render lit `render.yaml` et affiche le coût avant de créer quoi que ce soit.
2. Ressources créées : le service web, le worker Celery, Redis (Key Value) et Postgres.
3. L'URL publique est `https://surfacescan-xxxx.onrender.com`. Pour un domaine personnalisé : Settings → Custom Domains, puis un CNAME chez le registrar.

Les PDF sont stockés dans Postgres, car l'API et le worker ne partagent pas de disque sur un PaaS.

En développement, sans Docker :

```bash
cd backend && python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
docker run -d -p 6379:6379 redis:7-alpine
docker run -d -p 5432:5432 -e POSTGRES_USER=surfacescan -e POSTGRES_PASSWORD=surfacescan postgres:16-alpine
.venv/bin/uvicorn app.main:app --reload
.venv/bin/celery -A app.worker.celery_app worker -l info
cd ../frontend && npm install && npm run dev   # http://localhost:5173 (proxy /api vers :8000)
```

Tests : `cd backend && .venv/bin/pytest`

## Scan passif ou scan complet

Pour scanner les ports d'un domaine, son propriétaire doit avoir donné son autorisation. L'application l'impose de la façon suivante :

- **Domaine non vérifié : scan passif.** L'outil fait seulement ce que n'importe quel visiteur fait : consulter les journaux publics de certificats et le DNS, ouvrir la page d'accueil. Ce mode suffit pour un premier rapport à montrer à un prospect.
- **Domaine vérifié : scan complet.** Le client ajoute un enregistrement TXT `surfacescan-verify=<jeton>` sur son domaine, puis l'outil scanne aussi les ports.

`REQUIRE_DOMAIN_VERIFICATION=false` désactive ce contrôle. Ne l'utiliser qu'en local.

Garde-fous anti-SSRF : le scanner ne contacte que des IP publiques. Ce contrôle s'applique aux sous-domaines, aux redirections HTTP et au TLS.

## Anti-abus

- 5 scans par heure et par IP, et 200 scans par jour au total. Réglable avec `SCANS_PER_IP_PER_HOUR` et `SCANS_PER_DAY_GLOBAL`.
- Un domaine scanné il y a moins de 10 minutes renvoie le résultat existant au lieu de lancer un nouveau scan.

## API

| Méthode | Route | |
|---|---|---|
| POST | `/api/domains` `{domain}` | Enregistre le domaine et renvoie l'enregistrement TXT à poser |
| POST | `/api/domains/{domain}/verify` | Vérifie l'enregistrement TXT |
| POST | `/api/scans` `{domain}` | Lance un scan (complet si le domaine est vérifié, passif sinon) |
| GET | `/api/scans/{id}` | État, score, constats |
| GET | `/api/scans/{id}/report.pdf` | Rapport PDF |

## Prochaines étapes

- Comptes utilisateurs. Pour l'instant, l'ID aléatoire d'un scan est le seul secret qui protège son résultat (il n'existe pas de route qui liste les scans), et l'historique est conservé dans le navigateur.
- Migrations Alembic. Les tables sont aujourd'hui créées au démarrage.
- Vulnérabilités des extensions WordPress (API WPScan ou Wordfence Intelligence).
- Scans planifiés (Celery beat) et alertes par e-mail en cas de régression.
- Paiement Mobile Money (FedaPay / KKiaPay) pour les offres payantes.
