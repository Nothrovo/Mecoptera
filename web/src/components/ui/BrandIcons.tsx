import type { SVGProps } from 'react';

type IconProps = SVGProps<SVGSVGElement>;

/**
 * Mecoptera (Scorpionfly / Lalat Kalajengking):
 * Elongated downward beak (rostrum), 4 narrow swept wings, and signature upturned curled scorpion tail.
 */
export function MecopteraIcon({ className = 'w-4 h-4', ...props }: IconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.7}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
      {...props}
    >
      {/* Pair of narrow swept wings (fore + hind) */}
      <path
        d="M9.2 9.4 C11.4 4.0 15.8 2.8 18.4 4.5 C16.4 6.8 13.0 8.8 9.2 9.4 Z"
        fill="currentColor"
        fillOpacity={0.2}
      />
      <path
        d="M10.2 10.4 C13.2 7.4 17.2 7.6 19.2 9.4 C16.4 10.6 13.0 10.8 10.2 10.4 Z"
        fill="currentColor"
        fillOpacity={0.14}
      />
      {/* Wing longitudinal veins */}
      <path d="M10.0 9.0 L16.2 5.2" strokeWidth={1.1} opacity={0.8} />
      <path d="M10.8 10.2 L17.0 9.2" strokeWidth={1.1} opacity={0.75} />

      {/* Head, downward rostrum beak & twin antennae */}
      <circle cx="6.2" cy="8.8" r="1.45" fill="currentColor" fillOpacity={0.3} />
      <path d="M5.6 10.1 L4.3 13.4" strokeWidth={1.6} />
      <path d="M5.9 7.4 L4.0 4.6" strokeWidth={1.35} />
      <path d="M6.8 7.4 L6.0 4.0" strokeWidth={1.35} />

      {/* Slender thorax & upturned curled scorpion tail */}
      <path d="M7.5 9.3 L10.8 11.2 C13.8 13.2 17.4 13.2 19.5 10.8 C21.2 8.8 20.6 5.6 18.2 5.4 C16.8 5.3 16.0 6.4 16.7 7.4" strokeWidth={1.9} />
      <circle cx="17.1" cy="7.2" r="1.25" fill="currentColor" stroke="none" />

      {/* Delicate legs */}
      <path d="M8.6 10.2 L7.2 14.2" strokeWidth={1.25} />
      <path d="M10.4 11.2 L9.8 15.2" strokeWidth={1.25} />
      <path d="M12.2 12.2 L12.8 15.8" strokeWidth={1.25} />
    </svg>
  );
}

/**
 * Diptera (True Fly / Lalat Sejati):
 * Broad head, stout thorax/abdomen, 1 prominent pair of wings, and paired rear halteres (no tail).
 */
export function DipteraIcon({ className = 'w-4 h-4', ...props }: IconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.7}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
      {...props}
    >
      {/* Single prominent pair of fly wings */}
      <path
        d="M9.8 9.2 C5.2 6.8 2.4 10.2 3.5 14.2 C4.5 16.8 8.0 14.8 9.8 11.6 Z"
        fill="currentColor"
        fillOpacity={0.2}
      />
      <path
        d="M14.2 9.2 C18.8 6.8 21.6 10.2 20.5 14.2 C19.5 16.8 16.0 14.8 14.2 11.6 Z"
        fill="currentColor"
        fillOpacity={0.2}
      />
      <path d="M9.4 10.0 L4.8 12.6" strokeWidth={1.1} opacity={0.8} />
      <path d="M14.6 10.0 L19.2 12.6" strokeWidth={1.1} opacity={0.8} />

      {/* Paired rear halteres (signature Diptera balance knobs) */}
      <path d="M10.1 12.6 L8.1 14.5" strokeWidth={1.25} />
      <path d="M13.9 12.6 L15.9 14.5" strokeWidth={1.25} />
      <circle cx="7.8" cy="14.8" r="0.85" fill="currentColor" stroke="none" />
      <circle cx="16.2" cy="14.8" r="0.85" fill="currentColor" stroke="none" />

      {/* Short forward antennae & broad head */}
      <path d="M10.8 4.4 L9.7 2.8" strokeWidth={1.35} />
      <path d="M13.2 4.4 L14.3 2.8" strokeWidth={1.35} />
      <ellipse cx="12" cy="5.8" rx="2.5" ry="1.75" fill="currentColor" fillOpacity={0.32} />

      {/* Stout thorax & segmented abdomen */}
      <ellipse cx="12" cy="10.2" rx="2.35" ry="2.7" fill="currentColor" fillOpacity={0.24} />
      <ellipse cx="12" cy="16.0" rx="2.1" ry="3.3" fill="currentColor" fillOpacity={0.18} />
      <path d="M10.2 15.2 H13.8 M10.3 17.0 H13.7" strokeWidth={1.1} opacity={0.7} />
    </svg>
  );
}

/**
 * Neuroptera (Lacewing / Lalat Jala):
 * Long sweeping antennae, slender elongated body, and 4 broad rounded wings with net-vein lattice.
 */
export function NeuropteraIcon({ className = 'w-4 h-4', ...props }: IconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.6}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
      {...props}
    >
      {/* Four broad lacewing wings */}
      <path
        d="M10.8 8.3 C6.2 5.0 2.3 6.8 2.8 10.0 C3.2 12.2 7.2 11.7 10.8 9.7 Z"
        fill="currentColor"
        fillOpacity={0.18}
      />
      <path
        d="M13.2 8.3 C17.8 5.0 21.7 6.8 21.2 10.0 C20.8 12.2 16.8 11.7 13.2 9.7 Z"
        fill="currentColor"
        fillOpacity={0.18}
      />
      <path
        d="M10.8 10.1 C7.0 11.6 4.2 14.5 5.4 16.9 C6.7 18.5 9.6 15.7 10.8 11.5 Z"
        fill="currentColor"
        fillOpacity={0.14}
      />
      <path
        d="M13.2 10.1 C17.0 11.6 19.8 14.5 18.6 16.9 C17.3 18.5 14.4 15.7 13.2 11.5 Z"
        fill="currentColor"
        fillOpacity={0.14}
      />

      {/* Fine net/lattice cross-veins */}
      <path d="M9.6 8.8 L4.4 9.2 M7.2 7.3 L6.8 10.6 M9.6 11.4 L6.4 15.4" strokeWidth={0.95} opacity={0.75} />
      <path d="M14.4 8.8 L19.6 9.2 M16.8 7.3 L17.2 10.6 M14.4 11.4 L17.6 15.4" strokeWidth={0.95} opacity={0.75} />

      {/* Long sweeping antennae & slender head/body */}
      <path d="M11.2 4.1 Q8.8 1.6 6.2 2.4" strokeWidth={1.35} />
      <path d="M12.8 4.1 Q15.2 1.6 17.8 2.4" strokeWidth={1.35} />
      <circle cx="12" cy="5.2" r="1.3" fill="currentColor" fillOpacity={0.35} />
      <ellipse cx="12" cy="9.2" rx="1.25" ry="2.4" fill="currentColor" fillOpacity={0.3} />
      <path d="M12 11.6 V20.8" strokeWidth={1.75} />
      <path d="M11.2 14.5 H12.8 M11.2 17.3 H12.8" strokeWidth={1.1} opacity={0.75} />
    </svg>
  );
}
