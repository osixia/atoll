import { useEffect, useRef, useState } from 'react';

// Local slider value that follows the host level, except while the user drags.
// The new value is only sent to the host on commit.
export function useVolume(level: number, revision: number, onEditing: (editing: boolean) => void) {
  const [value, setValue] = useState(level);
  const editing = useRef(false);
  useEffect(() => { if (!editing.current) setValue(level); }, [level, revision]);
  useEffect(() => () => onEditing(false), []);
  const edit = (next: boolean) => { editing.current = next; onEditing(next); };
  return {
    value,
    sliderProps: {
      value: [value],
      onValueChange: ([next]: number[]) => setValue(next),
      onPointerDown: () => edit(true),
      onPointerUp: () => edit(false),
      onPointerCancel: () => edit(false),
    },
    endEdit: () => edit(false),
  };
}
