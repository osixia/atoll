import { useLayoutEffect, useRef, useState } from 'react';
import { cn } from '@/lib/utils';

interface Place { left: number; top: number; width: number; height: number; radius: string }

// The place of the item shown among those of list, found by selector, null
// for none. sliding, once another item was shown: at its place at once when
// the items appear or the window changes size before any change.
export function useShownPlace(active: string, selector: string) {
  const list = useRef<HTMLDivElement>(null);
  const shown = useRef(active);
  const [place, setPlace] = useState<Place | null>(null);
  const [sliding, setSliding] = useState(false);
  useLayoutEffect(() => {
    if (shown.current !== active) setSliding(true);
    shown.current = active;
    const element = list.current;
    if (!element) return;
    const measure = () => {
      const item = element.querySelector<HTMLElement>(selector);
      setPlace(item && {left: item.offsetLeft, top: item.offsetTop, width: item.offsetWidth, height: item.offsetHeight, radius: getComputedStyle(item).borderRadius});
    };
    measure();
    const resize = new ResizeObserver(measure);
    resize.observe(element);
    return () => resize.disconnect();
  }, [active, selector]);
  return {list, place, sliding};
}

// The pill of the tab shown, which slides to the next one under its name:
// shared by the tabs of a page (PageTabs), those of the header and the steps
// of the start and the installation (Steps). list goes on what holds the
// tabs, made relative, the pill first in it, its look given by className.
export function useTabPill(active: string) {
  const {list, place, sliding} = useShownPlace(active, '[data-state="active"]');
  const pill = (className: string) => place && <span aria-hidden data-slot="tab-pill" style={{left: place.left, top: place.top, width: place.width, height: place.height}}
    className={cn('absolute', sliding && 'transition-[left,width] duration-200 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none', className)}/>;
  return {list, pill};
}
