"""Anti-bruteforce léger sur `/api/auth/login` (2026-09-12, durcissement).

CLAUDE.md documentait explicitement l'absence de limitation de tentatives comme un choix
assumé de v1 ("outil interne, non exposé sur Internet, argon2 ralentit déjà nativement le
brute-force"). argon2 renchérit CHAQUE tentative (bon), mais ne STOPPE jamais un attaquant
persistant — un verrou temporaire après N échecs, si. Ajouté ici en défense en profondeur
maintenant que le dashboard peut être joignable en LAN.

Deux compteurs (2026-12-30, auparavant l'IP seule) :
- **(IP, identifiant)**, seuil bas : derrière un proxy qui ne transmet pas l'IP réelle, tout le
  monde partage la même adresse — 10 échecs d'une seule personne bloquaient toute l'équipe ;
- **IP seule**, seuil plus haut : un attaquant qui ferait tourner les identifiants depuis une même
  IP reste arrêté.
Jamais l'identifiant SEUL : un tiers pourrait sinon verrouiller le compte d'un utilisateur légitime
depuis n'importe où en déclenchant des échecs sur son nom (déni de service).

L'IP réelle vient d'uvicorn, qui lit `X-Forwarded-For` si le proxy est de confiance (loopback par
défaut, sinon `FORWARDED_ALLOW_IPS`) — jamais lue à la main ici, elle serait falsifiable.

En mémoire de process (dict + verrou), remis à zéro au redémarrage — acceptable pour un outil
interne à quelques comptes : un redémarrage n'est pas un vecteur qu'un attaquant contrôle, et
la persistance d'un compteur d'échecs n'apporterait rien face à la menace réelle (brute-force
en ligne soutenu). `time.monotonic()` plutôt que l'horloge murale : immunisé contre un
changement d'heure système (NTP, DST) qui fausserait une fenêtre calculée en temps absolu.
"""
import threading
import time

# Après _MAX_FAILURES échecs dans une fenêtre de _WINDOW_SECONDS, la clé est verrouillée pendant
# _LOCKOUT_SECONDS. Valeurs volontairement généreuses : ne jamais gêner un humain qui se trompe
# deux-trois fois de mot de passe, tout en cassant net un brute-force automatisé.
_MAX_FAILURES = 10
_MAX_FAILURES_PER_IP = 30
_WINDOW_SECONDS = 300
_LOCKOUT_SECONDS = 300

_lock = threading.Lock()
_failures: dict[tuple[str, ...], list[float]] = {}
_locked_until: dict[tuple[str, ...], float] = {}


def _pair_key(ip: str, username: str) -> tuple[str, str]:
    return ip, username.strip().lower()[:100]


def _prune(now: float) -> None:
    """Oublie fenêtres et verrous expirés — sinon un identifiant inventé par tentative ferait
    grossir ces dicts sans limite."""
    for key in [k for k, window in _failures.items() if now - window[-1] >= _WINDOW_SECONDS]:
        del _failures[key]
    for key in [k for k, until in _locked_until.items() if now >= until]:
        del _locked_until[key]


def check(ip: str, username: str) -> float | None:
    """Secondes de blocage restantes pour cette tentative, `None` si elle est permise."""
    now = time.monotonic()
    with _lock:
        until = max(_locked_until.get(key, 0.0) for key in ((ip,), _pair_key(ip, username)))
    return until - now if until > now else None


def record_failure(ip: str, username: str) -> None:
    """Enregistre un échec ; déclenche un verrou si un seuil est atteint dans la fenêtre
    glissante."""
    now = time.monotonic()
    with _lock:
        _prune(now)
        for key, limit in ((_pair_key(ip, username), _MAX_FAILURES), ((ip,), _MAX_FAILURES_PER_IP)):
            window = [t for t in _failures.get(key, []) if now - t < _WINDOW_SECONDS]
            window.append(now)
            _failures[key] = window
            if len(window) >= limit:
                _locked_until[key] = now + _LOCKOUT_SECONDS
                del _failures[key]


def reset(ip: str, username: str) -> None:
    """Appelé sur une connexion réussie. Le compteur de l'IP seule reste : sinon, se connecter à
    son propre compte entre deux rafales suffirait à le remettre à zéro."""
    with _lock:
        _failures.pop(_pair_key(ip, username), None)
