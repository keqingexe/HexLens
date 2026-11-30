import React from 'react';

interface LogoProps {
  size?: number;
  className?: string;
}

export const HexLensLogo: React.FC<LogoProps> = ({ size = 32, className = '' }) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 32 32"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={className}
    aria-label="HexLens"
  >
    {/* Hexagon outline */}
    <path
      d="M16 2L28.124 9V23L16 30L3.876 23V9L16 2Z"
      stroke="rgba(255,255,255,0.12)"
      strokeWidth="1"
      fill="rgba(255,255,255,0.03)"
    />
    {/* Inner hexagon */}
    <path
      d="M16 7L24.124 11.5V20.5L16 25L7.876 20.5V11.5L16 7Z"
      stroke="rgba(59,130,246,0.6)"
      strokeWidth="0.75"
      fill="rgba(59,130,246,0.06)"
    />
    {/* Lens circle */}
    <circle
      cx="16"
      cy="16"
      r="5"
      stroke="#3b82f6"
      strokeWidth="1.25"
      fill="rgba(59,130,246,0.1)"
    />
    {/* Lens crosshair */}
    <circle cx="16" cy="16" r="1.5" fill="#3b82f6" />
    {/* Lens glint */}
    <circle cx="14.5" cy="14.5" r="0.75" fill="rgba(255,255,255,0.5)" />
    {/* Scan line */}
    <line
      x1="16"
      y1="11"
      x2="16"
      y2="21"
      stroke="rgba(59,130,246,0.25)"
      strokeWidth="0.5"
      strokeDasharray="1 2"
    />
    <line
      x1="11"
      y1="16"
      x2="21"
      y2="16"
      stroke="rgba(59,130,246,0.25)"
      strokeWidth="0.5"
      strokeDasharray="1 2"
    />
  </svg>
);
