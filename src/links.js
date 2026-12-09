'use strict';

// Liens fixes. Aucun identifiant de visiteur : seules des étiquettes de campagne statiques.
const KEY_URL = 'https://attackscout.com/espace/cles?utm_source=github-action&utm_medium=ci&utm_campaign=github-action-cle';
const PRICING_URL = 'https://attackscout.com/fr/tarifs?utm_source=github-action&utm_medium=ci&utm_campaign=github-action-check';
// Audit complet (note A à F, échéances, logiciels exposés) depuis le résumé du mode sans clé.
const AUDIT_URL = 'https://attackscout.com/en?utm_source=github-action&utm_medium=ci&utm_campaign=external-check';

module.exports = { KEY_URL, PRICING_URL, AUDIT_URL };
