import React from 'react';

/**
 * KubeCut split-cube monogram: the same geometry as buildLogoHtml() in
 * scripts/generate-visuals.mjs (cluster prism in ink, severed cobalt slab).
 * Colours come from CSS variables so the mark follows the active theme.
 */
export const BrandMonogram: React.FC<{ size?: number }> = ({ size = 26 }) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 60 60"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    aria-hidden="true"
  >
    <polygon
      points="28,4 5,17 5,45 28,58 46,48 46,35 28,45 14,37 14,22 28,14"
      style={{ fill: 'var(--ink)' }}
    />
    <polygon points="18,24 25,20 25,40 18,36" style={{ fill: 'var(--ink)' }} opacity="0.22" />
    <g transform="translate(5.5, -3.5)">
      <polygon points="28,7.5 48.5,19.5 48.5,35.5 28,23.5" style={{ fill: 'var(--accent)' }} />
      <polygon
        points="28,7.5 48.5,19.5 39,25 18.5,13"
        style={{ fill: 'var(--accent)' }}
        opacity="0.58"
      />
    </g>
  </svg>
);

export const BrandLockup: React.FC = () => (
  <a className="brand" href="./" aria-label="KubeCut home">
    <BrandMonogram size={26} />
    <span className="brand-word">
      Kube<span>Cut</span>
    </span>
  </a>
);
