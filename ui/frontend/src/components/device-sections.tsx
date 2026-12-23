import { useState, type ReactNode } from 'react';
import { api, asksKeyboard, hostOnly, pending, type EnvironmentStatus, type Peripheral } from '@/bridge';
import { ConnectButton, DetachButton, DeviceItem, ForgetMenu, IgnoreButton, KeyboardAnswer, StopKeyboardButton, stoppable, UseInButton } from '@/components/device-control';
import { Button } from '@/components/ui/button';
import { ItemActions } from '@/components/ui/item';
import { SettingsGroup, SettingsLabel, SettingsRow } from '@/components/settings-group';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
import { ChevronRight } from 'lucide-react';
import { EnvironmentIcon } from '@/components/environment-label';

type Run = (action: () => Promise<void>) => Promise<void>;

// The same partition, section layout and actions for USB, Bluetooth and
// cameras, as the Wi-Fi networks for what is known but not connected. Only
// the camera wording differs.
// A device the person left on the computer, by ignoring it or taking it
// from its islet.
const onComputer = (d: Peripheral) => !!d.ignored && !d.attached && !d.refusal;

// searched: the search of the Bluetooth view has been running long enough
// for a device it does not hear to be out of range rather than not heard
// yet; nearby, the devices around to pair, between the saved ones and those
// out of range, as the other networks of the Wi-Fi view: titled only below
// other devices, « autres » saying nothing alone.
// noSearch: no search runs in this view, which says nothing of what it hears.
// environment: the identifier of the islet of the view, empty without.
export function DeviceSections({devices, environment, colors, islets, busy, run, camera = false, searched = false, nearby, hostView = false, hideSubject = false, noSearch = false}: {
  devices: Peripheral[]; environment: string; colors: Record<string, string>; islets: Pick<EnvironmentStatus, 'id' | 'name' | 'color' | 'icon'>[];
  busy: boolean; run: Run; camera?: boolean; searched?: boolean; nearby?: (titled: boolean) => ReactNode; hostView?: boolean; hideSubject?: boolean;
  noSearch?: boolean;
}) {
  // The paired device asked to be forgotten, by its star.
  const [forgetting, setForgetting] = useState('');
  // A keyboard to accept serves the host, but its question comes here.
  const present = devices.filter(d => d.connected && (!hostOnly(d) || !!d.waiting));
  const elsewhere = present.filter(d => d.attached && d.attached !== environment && (!environment || d.allowed.includes(environment)));
  // Keyboards, mice and the Bluetooth of the computer, whatever answer a
  // keyboard got: it stays where it was answered; and the devices the
  // person left on the computer, which can still go to an islet.
  const computer = devices.filter(d => d.connected && ((hostOnly(d) || !!d.declined) && !d.waiting || onComputer(d)));
  // Offer devices usable here before devices that stay on the computer.
  // Keep their existing order within each group.
  const usableHere = (d: Peripheral) => !!environment && d.allowed.includes(environment) && !d.refusal && !asksKeyboard(d) && !d.declined && !stoppable(d);
  const available = [...elsewhere, ...computer].sort((a, b) => Number(usableHere(b)) - Number(usableHere(a)));
  // Paired but not connected, as the saved Wi-Fi networks: in range, or not
  // heard yet, or out of range once the search had its time.
  const known = devices.filter(d => d.paired && !d.connected);
  const before = [
    {id: 'waiting', title: '', devices: present.filter(d => pending(d) && (asksKeyboard(d) || (environment ? d.allowed.includes(environment) : d.allowed.length > 0)))},
    {id: 'here', title: camera ? 'Utilisées' : 'Utilisés', devices: present.filter(d => !!environment && d.attached === environment)},
    {id: 'available', title: 'Disponibles', devices: available},
    {id: 'saved', title: camera ? 'Enregistrées' : 'Enregistrés', devices: known.filter(d => d.heard || !searched)},
  ];
  const after = [
    {id: 'away', title: 'Hors de portée', devices: known.filter(d => !d.heard && searched)},
    {id: 'unavailable', title: 'Non disponibles', devices: present.filter(d => !d.declined && !onComputer(d) && (d.refusal || (!!environment && !asksKeyboard(d) && !d.allowed.includes(environment) && d.attached !== environment)))},
  ];
  const islet = islets.find(e => e.id === environment);
  const unavailable = after.find(section => section.id === 'unavailable')?.devices ?? [];
  // Each section a group of rows under its small title, as in the full
  // window.
  const render = (section: {id: string; title: string; devices: Peripheral[]}) => <section key={section.id} className="grid gap-2" aria-label={section.title || undefined}>
    {section.id !== 'here' && section.title && <SettingsLabel>{section.title}</SettingsLabel>}
    <SettingsGroup>
    {section.id === 'here' && !section.devices.length && !before[0].devices.length && <SettingsRow description={camera ? 'Aucune caméra pour le moment.' : 'Aucun périphérique pour le moment.'}/>}
    {section.devices.map(d => {
      // Where it comes from, in the section of the available devices.
      const from = section.id === 'available' ? (elsewhere.includes(d) ? 'elsewhere' : 'computer') : section.id;
      // Paired over Bluetooth: its menu, as a saved Wi-Fi network, asks to forget it.
      const saved = d.bus === 'bluetooth' && d.paired;
      // A neutral outline for the available ones and one used in another
      // islet, not its colour.
      return <DeviceItem key={d.id} rows device={d} colors={colors} islets={islets} plain={section.id === 'available' || !!d.attached && d.attached !== environment}
        below={saved && forgetting === d.id && <div className="grid w-full gap-2 text-sm">
          <p>Oublier « {d.label} » ? Il faudra le jumeler de nouveau.{d.connected && ' Il sera déconnecté.'}</p>
          <div className="flex gap-2">
            <Button size="sm" variant="destructive" disabled={busy} onClick={() => { setForgetting(''); void run(() => api().ForgetBluetooth(d.id)); }}>Oublier</Button>
            <Button size="sm" variant="ghost" onClick={() => setForgetting('')}>Annuler</Button>
          </div>
        </div>}
        // A status only when it tells something the section does not: where
        // a device used elsewhere is, why one is refused, that a keyboard to
        // accept types nothing, why one that stays on the computer has no
        // action, that the search did not hear one yet.
        status={d.notOffered ? 'Non autorisé · à changer dans Périphériques'
          : d.refusal || asksKeyboard(d) || d.declined || from === 'elsewhere' || hostOnly(d) ? undefined
          : section.id === 'saved' && !d.heard && !noSearch ? 'Recherche…'
          : null}>
        {(from === 'computer' ? !!d.declined || stoppable(d) || onComputer(d) && d.allowed.includes(environment) : section.id !== 'unavailable') && <ItemActions>
          {section.id === 'here' ? <DetachButton device={d} islets={islets} busy={busy} run={run}/>
            // Paired, not connected: in an islet that may have it, used in one
            // gesture, connected on the way; elsewhere, connected. Not heard:
            // out of range, or paired and silent to a search while it could
            // still connect, as many headsets and mice; it can be tried.
            : (section.id === 'saved' || section.id === 'away') && usableHere(d) ? <UseInButton device={d} environment={environment} islets={islets} busy={busy} run={run}/>
            // In the view of an islet, only what the computer keeps connects:
            // a device for the islets it may not use stays listed, blocked.
            : section.id === 'saved' || section.id === 'away' ? (!environment || hostOnly(d)) && <ConnectButton device={d} busy={busy} run={run}/>
            : asksKeyboard(d) || d.declined ? <KeyboardAnswer device={d} busy={busy} run={run}/>
            : stoppable(d) ? <StopKeyboardButton device={d} busy={busy} run={run}/>
            : <>
              {environment && <UseInButton device={d} environment={environment} islets={islets} busy={busy} run={run}/>}
              {section.id === 'waiting' && <IgnoreButton device={d} busy={busy} run={run}/>}
            </>}
        </ItemActions>}
        {saved && forgetting !== d.id && <ItemActions><ForgetMenu name={d.label} busy={busy} forget={() => setForgetting(d.id)}/></ItemActions>}
      </DeviceItem>;
    })}
    </SettingsGroup>
  </section>;
  // Without islet on the screen, nothing to give: only the Bluetooth view
  // keeps its devices, which the computer pairs and connects (hostView).
  // A keyboard to accept serves the computer, so its question still comes
  // here, as every bar marks it.
  if (!environment && !hostView) {
    const keyboards = before[0].devices.filter(asksKeyboard);
    if (!keyboards.length) return <SettingsGroup><SettingsRow description="Aucun îlot sur cet écran."/></SettingsGroup>;
    return render({...before[0], devices: keyboards});
  }
  return <>
    <div className="grid gap-2">
      {environment && !hideSubject && <SettingsLabel className="flex items-center gap-1.5">
        {islet && <EnvironmentIcon environment={islet} className="size-3.5"/>}{islet?.name}
      </SettingsLabel>}
      {before.slice(0, 2).filter(section => section.devices.length || (section.id === 'here' && !!environment && !before[0].devices.length)).map(render)}
    </div>
    {before.slice(2).filter(section => section.devices.length).map(render)}
    {nearby?.(before.some(section => section.devices.length > 0))}
    {after.filter(section => section.devices.length && section.id !== 'unavailable').map(render)}
    {/* Nothing to do there: folded, its count beside its title. */}
    {unavailable.length > 0 && <Collapsible className="grid gap-2">
      <CollapsibleTrigger className="group flex w-fit items-center gap-1 px-1 text-[13px] font-semibold text-muted-foreground">
        Non disponibles ({unavailable.length})<ChevronRight className="size-3.5 transition-transform group-data-[state=open]:rotate-90"/>
      </CollapsibleTrigger>
      <CollapsibleContent>{render({id: 'unavailable', title: '', devices: unavailable})}</CollapsibleContent>
    </Collapsible>}
  </>;
}

