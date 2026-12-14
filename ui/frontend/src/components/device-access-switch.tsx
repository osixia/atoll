import { useState } from 'react';
import { api, type State } from '@/bridge';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { Switch } from '@/components/ui/switch';

type Run = (action: () => Promise<void>) => Promise<void>;

// Ask only when closing USB can interrupt writes on a device in an islet.
// Camera, microphone and speakers stop immediately; host input is outside
// this guest-access gate.
export function DeviceAccessSwitch({kind, state, busy, run}: {kind: 'usb' | 'camera' | 'microphone' | 'speakers'; state: State; busy: boolean; run: Run}) {
  const [confirm, setConfirm] = useState(false);
  const [failure, setFailure] = useState('');
  const access = state.deviceAccess;
  const camera = kind === 'camera';
  const checked = kind === 'microphone' ? access.microphoneEnabled : kind === 'speakers' ? access.speakersEnabled
    : camera ? access.usbEnabled && access.cameraEnabled : access.usbEnabled;
  // Cut by the policy: shown, not given back.
  const imposed = !!{usb: access.usbImposed, camera: access.cameraImposed || access.usbImposed, microphone: access.microphoneImposed, speakers: access.speakersImposed}[kind];
  const disabled = busy || imposed || !access.available || (camera && !access.usbEnabled);
  const label = {usb: 'Activer l’accès USB des îlots', camera: 'Activer la caméra', microphone: 'Utiliser le micro', speakers: 'Utiliser les haut-parleurs'}[kind];
  const apply = (enabled: boolean) => void run(async () => {
    setFailure('');
    try { await api().SetDeviceAccess(kind, enabled); setConfirm(false); }
    catch (cause) { setFailure(cause instanceof Error ? cause.message : String(cause)); throw cause; }
  });
  return <>
    <Switch id={`device-access-${kind}`} aria-label={label} checked={checked} disabled={disabled}
      onCheckedChange={enabled => {
        if (!enabled && kind === 'usb' && state.devices.some(d => d.bus === 'usb' && d.kind === 'storage' && d.attached)) setConfirm(true);
        else apply(enabled);
      }}/>
    <Dialog open={confirm} onOpenChange={open => { if (!busy) { setConfirm(open); setFailure(''); } }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Désactiver l’accès USB ?</DialogTitle>
          <DialogDescription>Une clé ou un disque est utilisé dans un îlot. Enregistrez vos fichiers et éjectez-le depuis cet îlot avant de continuer.</DialogDescription>
        </DialogHeader>
        {failure && <p role="alert" className="text-sm text-destructive">{failure}</p>}
        <DialogFooter>
          <Button variant="ghost" disabled={busy} onClick={() => setConfirm(false)}>Annuler</Button>
          <Button variant="outline" disabled={busy} onClick={() => apply(false)}>Désactiver</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </>;
}
