import { cn } from '@/lib/utils';

// Where the pages ask the picture of the personalization (internal/background).
const backgroundURL = '/osixia-atoll/background.jpg';

// The picture of the personalization behind the waves, covering its box,
// under a shade that keeps what is above it readable; version asks it again
// once changed. Never in the bars.
export function BackgroundPicture({version, shade}: {version: number; shade: string}) {
  return <div aria-hidden className="pointer-events-none absolute inset-0">
    <div className="absolute inset-0 bg-cover bg-center" style={{backgroundImage: `url(${backgroundURL}?v=${version})`}}/>
    <div className={cn('absolute inset-0', shade)}/>
  </div>;
}
