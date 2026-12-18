import type { State } from '@/bridge';

// What the bar shows, said by the screen reader, which cannot reach the bar
// with the keyboard (ARCHITECTURE.md 10.8): the time and the date, the
// battery and the connection.

// « 14 h 05, jeudi 20 novembre ».
export function timeWords(now: Date) {
  const date = now.toLocaleDateString('fr-FR', {weekday: 'long', day: 'numeric', month: 'long'});
  return `${now.getHours()} h ${String(now.getMinutes()).padStart(2, '0')}, ${date}`;
}

// « Batterie 80 %, en charge. Wi-Fi Maison. »
export function statusWords(state: State) {
  const b = state.power.battery;
  const battery = b?.measured
    ? `Batterie ${b.percentage} %${b.charging ? ', en charge' : b.onMains ? ', sur secteur' : b.minutes > 0 ? `, ${Math.floor(b.minutes / 60)} h ${String(b.minutes % 60).padStart(2, '0')} restantes` : ''}`
    : state.power.source === 'mains' ? 'Sur secteur' : '';
  const wifi = state.networks.find(n => n.active);
  const connection = wifi ? `Wi-Fi ${wifi.name}` : state.ethernet.some(e => e.connected) ? 'Câble connecté' : 'Aucune connexion';
  const internet = (wifi || state.ethernet.some(e => e.connected)) && {ipv6Only: 'Internet inaccessible pour Atoll sur ce réseau IPv6', limited: 'Internet ne répond pas', portal: 'une page de connexion est à remplir', none: 'pas d’Internet', full: '', '': ''}[state.internet ?? ''];
  return [battery, [connection, internet].filter(Boolean).join(', ')].filter(Boolean).join('. ') + '.';
}
