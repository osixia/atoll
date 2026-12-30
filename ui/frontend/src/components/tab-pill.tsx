import { useLayoutEffect, useRef, useState, type CSSProperties } from 'react';
import { cn } from '@/lib/utils';

// The pill of the tab shown, which slides to the next one under its name:
// shared by the tabs of a page (PageTabs) and those of the header. list goes
// on the TabsList, made relative, the pill first in it, its look given by
// className. At its place at once when the tabs appear or the window changes
// size before any change of tab.
export function useTabPill(active: string) {
  const list = useRef<HTMLDivElement>(null);
  const shown = useRef(active);
  const [place, setPlace] = useState<CSSProperties | null>(null);
  const [sliding, setSliding] = useState(false);
  useLayoutEffect(() => {
    if (shown.current !== active) setSliding(true);
    shown.current = active;
    const element = list.current;
    if (!element) return;
    const measure = () => {
      const tab = element.querySelector<HTMLElement>('[data-state="active"]');
      if (tab) setPlace({left: tab.offsetLeft, top: tab.offsetTop, width: tab.offsetWidth, height: tab.offsetHeight});
    };
    measure();
    const resize = new ResizeObserver(measure);
    resize.observe(element);
    return () => resize.disconnect();
  }, [active]);
  const pill = (className: string) => place && <span aria-hidden data-slot="tab-pill" style={place}
    className={cn('absolute', sliding && 'transition-[left,width] duration-200 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none', className)}/>;
  return {list, pill};
}
