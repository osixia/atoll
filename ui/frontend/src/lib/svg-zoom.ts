// Under the zoom of the page (the size chosen for a screen, 125 % for
// example), WebKitGTK zooms the CSS lengths of the transforms inside an SVG
// a second time, while its user units are already zoomed with it: a monkey
// moved by translate(84px, 44px) goes 25 % too far, a sun turns around the
// wrong point. Measured rather than deduced from the zoom, so that it stays
// right on a dense screen or once WebKit no longer does it: a hidden probe
// moves a mark by 10px in a drawing of 100 units on 100px. The decorations
// whose drawings move inside (.svg-unzoomed, styles.css) take the inverse
// zoom; their size, in percentages, does not change. Measured again when the
// page changes size, as when its zoom changes.
let probe: {svg: SVGSVGElement; mark: SVGGElement} | undefined;

function measure() {
  if (!probe) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 100 100');
    svg.setAttribute('aria-hidden', 'true');
    svg.style.cssText = 'position:fixed;left:-200px;top:0;width:100px;height:100px;visibility:hidden;pointer-events:none';
    const mark = document.createElementNS(ns, 'g');
    mark.style.transform = 'translate(10px, 0)';
    const rect = document.createElementNS(ns, 'rect');
    rect.setAttribute('width', '1');
    rect.setAttribute('height', '1');
    mark.append(rect);
    svg.append(mark);
    document.body.append(svg);
    probe = {svg, mark};
  }
  const moved = probe.mark.getBoundingClientRect().x - probe.svg.getBoundingClientRect().x;
  const factor = moved / 10;
  const fix = factor > 0.1 && factor < 10 ? Math.round(10000 / factor) / 10000 : 1;
  document.documentElement.style.setProperty('--svg-zoom', String(fix));
}

export function followSvgZoom() {
  measure();
  window.addEventListener('resize', measure, {passive: true});
}
