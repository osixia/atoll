import { useState } from 'react';
import { Copy, QrCode } from 'lucide-react';
import { toast } from 'sonner';
import { api, type TransferActivation } from '@/bridge';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

// A code the computer has just given, shown once (an export code, an
// activation code after an import): by groups of four, large, to copy out
// by hand; « Copier le code »; and its QR code on demand only, a camera
// reading one from farther than text (ARCHITECTURE.md 6.0.1). exact: a key
// written as it is, its own separators kept (that of the secure journal).
export function CodeShown({code, label, exact = false}: {code: string; label: string; exact?: boolean}) {
  const [qr, setQR] = useState<{size: number; path: string} | null>(null);
  const groups = code.match(exact ? /[^-/]+[-/]?/g : /.{1,4}/g) ?? [];
  const copy = async () => {
    const copied = await window.runtime?.ClipboardSetText?.(exact ? code : groups.join('-'));
    if (copied) toast.success(exact ? 'Clé copiée.' : 'Code copié.');
    else toast.error(exact ? 'Sélectionnez la clé pour la copier.' : 'Sélectionnez le code pour le copier.');
  };
  const draw = () => void api().CodeQR(code).then(setQR).catch(error => toast.error(String(error)));
  return <div className="grid gap-3">
    <div role="group" aria-label={`${label} : ${groups.join(' ')}`} className={cn('grid select-text grid-cols-3 gap-x-6 gap-y-2 rounded-xl border bg-card px-5 py-5 text-center font-mono font-medium', exact ? 'text-lg' : 'text-2xl tracking-[0.12em]')}>
      {groups.map((g, i) => <span key={i} aria-hidden>{g}</span>)}
    </div>
    {qr && qr.size > 0 && <svg role="img" aria-label={`${label} en QR code`} viewBox={`0 0 ${qr.size} ${qr.size}`} className="mx-auto size-44 rounded-lg bg-white" shapeRendering="crispEdges">
      <path d={qr.path} fill="#000"/>
    </svg>}
    <div className="flex flex-wrap gap-2">
      <Button type="button" variant="outline" onClick={() => void copy()}><Copy/>{exact ? 'Copier la clé' : 'Copier le code'}</Button>
      {!qr && <Button type="button" variant="ghost" onClick={draw}><QrCode/>Afficher en QR code</Button>}
    </div>
  </div>;
}

// The activation codes of people, each under her name, shown once (after
// an export, after an import).
export function PersonCodes({activations}: {activations: TransferActivation[]}) {
  return <>{activations.map(activation => <div key={activation.person} className="grid gap-2">
    <p className="text-sm font-medium">{activation.name}</p>
    <CodeShown code={activation.code} label={`Code d’activation de ${activation.name}`}/>
  </div>)}</>;
}
