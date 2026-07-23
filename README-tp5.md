# TP5 — Bat-Auth (fournisseur d'identité maison)

Écosystème OAuth 2.0 (Authorization Code + PKCE S256) codé *from scratch*, à trois process.

## Lancer (trois terminaux)

    npm run start:idp   # serveur d'autorisation  http://localhost:4000
    npm run start:rs    # serveur de ressources   http://localhost:5000
    npm start           # client Batcave          http://localhost:3000

Puis ouvrir http://localhost:3000/auth/login et cliquer **« Connexion via Bat-Auth »**.

Compte de test : `bruce@wayne.com` / `Batcave2026!`

> **⚠️ macOS et le port 5000** : le récepteur AirPlay (Réglages Système → Général → AirDrop et
> Handoff → **Récepteur AirPlay**) occupe le port 5000. Le désactiver, ou lancer le serveur de
> ressources sur un autre port :
>
>     PORT=5001 npm run start:rs
>     BATAUTH_RESOURCE_URL=http://localhost:5001 npm start   # pointer le client vers 5001

## Flux

1. Le client (:3000) génère `code_verifier` + `code_challenge` (S256) + `state`, puis redirige vers `:4000/authorize`.
2. `:4000` affiche un formulaire de login ; après authentification, il délivre un `code` d'autorisation à usage unique.
3. Le client échange `code` + `code_verifier` contre un **JWT signé** sur `:4000/token` (vérification PKCE).
4. Le client appelle `:5000/api/missions` avec `Authorization: Bearer <jwt>` et affiche les missions.

## Configuration

Chaque serveur lit son `.env` (non versionné). `:4000` et `:5000` **partagent le même `JWT_SECRET`**
(signature/vérification HS256). Voir `oauth-provider/.env` et `resource-server/.env`.

## Tests

    npm test    # node --test tests/

Couvre : PKCE, base+seed, /authorize, /token (+ cas négatifs : mauvais verifier, code rejoué/expiré,
redirect_uri incohérent), serveur de ressources (JWT falsifié/expiré/mauvaise audience), routes client,
et le flux bout-en-bout des 3 apps (nominal + annulation).
