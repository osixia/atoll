const decimal = new Intl.NumberFormat('fr-FR', {maximumFractionDigits: 1});
export const integer = new Intl.NumberFormat('fr-FR', {maximumFractionDigits: 0});
export const bytes = (value: number | null) => value === null ? 'Indisponible'
  : value >= 1e9 ? `${decimal.format(value / 1e9)} Go`
  : value >= 1e6 ? `${integer.format(value / 1e6)} Mo`
  : value === 0 ? '0 Mo' : '< 1 Mo';
