import React from 'react';

/**
 * Shear rolling S-wave Shearwater monogram: identical 4-path geometry to
 * packages/web/public/favicon.svg and buildLogoHtml() in scripts/generate-visuals.mjs.
 * Colours come from CSS variables so the mark follows the active theme.
 */
export const BrandMonogram: React.FC<{ size?: number }> = ({ size = 26 }) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 100 100"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    aria-hidden="true"
  >
    <path
      d="M 91 27 C 83 24.5, 75.5 23.8, 68 25.5 C 57.5 17.5, 42 11, 24 9.5 C 34 20, 44 30.5, 52.5 40.5 C 40.5 48, 28 59, 20 71.5 C 35 64.5, 50 55.5, 61.5 46 C 69 40, 76 35.5, 83.5 32.2 C 87 30.6, 89.5 29.2, 91 27 Z"
      style={{ fill: 'var(--ink)' }}
    />
    <path
      d="M 42.5 42.2 L 14.5 46.2 L 27.5 50.2 L 45 46.5 Z"
      style={{ fill: 'var(--ink)' }}
      opacity="0.46"
    />
    <path
      d="M 27 77.5 C 37 70.5, 49.5 64, 64.5 62 C 53.5 66.5, 43 72, 34.5 78.2 Z"
      style={{ fill: 'var(--accent)' }}
      opacity="0.44"
    />
    <path
      d="M 7 85.5 C 16 88.5, 25 87.5, 34 83.5 C 44 79, 54 71.5, 67.5 69.5 C 77 68, 85 70, 92 74.5 C 84 74.8, 76.5 75.8, 67.5 78.8 C 55.5 82.8, 45.5 89.5, 32 91.5 C 21.5 93, 13 90.2, 7 85.5 Z"
      style={{ fill: 'var(--accent)' }}
    />
  </svg>
);

export const BrandLockup: React.FC = () => (
  <a className="brand" href="./" aria-label="Shear home">
    <BrandMonogram size={26} />
    <span className="brand-word">Shear</span>
  </a>
);
