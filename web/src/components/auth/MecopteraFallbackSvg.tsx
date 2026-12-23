import { useId } from 'react';

/**
 * Lightweight geometric 2D 3/4-profile Mecoptera (scorpionfly) perched on a twig.
 * Used on mobile (< 1024px) for instant rendering & battery efficiency, and as WebGL fallback.
 */
export function MecopteraFallbackSvg({ className = '' }: { className?: string }) {
  const uid = useId();
  const glowId = `${uid}-glow`;
  const bandGradId = `${uid}-band`;

  return (
    <svg
      viewBox="0 0 520 340"
      fill="none"
      className={`w-full max-w-[460px] h-auto select-none ${className}`}
      role="img"
      aria-label="Ilustrasi geometris Mecoptera (lalat kalajengking) hinggap di ranting"
    >
      <defs>
        <radialGradient id={glowId} cx="50%" cy="48%" r="48%">
          <stop offset="0%" stopColor="var(--ws-accent)" stopOpacity="0.22" />
          <stop offset="65%" stopColor="var(--ws-accent)" stopOpacity="0.06" />
          <stop offset="100%" stopColor="var(--ws-accent)" stopOpacity="0" />
        </radialGradient>
        <linearGradient id={bandGradId} x1="0%" y1="0%" x2="100%" y2="0%">
          <stop offset="0%" stopColor="var(--ws-accent)" stopOpacity="0.16" />
          <stop offset="100%" stopColor="var(--primary-bg)" stopOpacity="0.08" />
        </linearGradient>
      </defs>

      {/* Ambient radial glow & radar reticle */}
      <circle cx="260" cy="172" r="142" fill={`url(#${glowId})`} />
      <g stroke="var(--line-strong)" opacity="0.65">
        <circle cx="260" cy="172" r="128" strokeWidth="0.8" strokeDasharray="3 6" />
        <circle cx="260" cy="172" r="92" strokeWidth="0.8" />
        <circle cx="260" cy="172" r="56" strokeWidth="0.6" strokeDasharray="2 5" />
        <line x1="116" y1="172" x2="138" y2="172" strokeWidth="0.9" />
        <line x1="382" y1="172" x2="404" y2="172" strokeWidth="0.9" />
        <line x1="260" y1="32" x2="260" y2="52" strokeWidth="0.9" />
        <line x1="260" y1="292" x2="260" y2="312" strokeWidth="0.9" />
      </g>

      {/* Low-poly geometric twig perch */}
      <g>
        <polygon
          points="72,262 184,230 282,226 376,222 448,204 446,210 374,232 280,238 186,242 74,274"
          fill="var(--surface-solid)"
          fillOpacity="0.68"
          stroke="var(--line-strong)"
          strokeWidth="1.2"
          strokeLinejoin="round"
        />
        <polyline
          points="74,268 186,236 282,231 376,226 446,207"
          stroke="var(--ws-accent)"
          strokeWidth="0.9"
          opacity="0.7"
        />
        {/* Small secondary shoots */}
        <polyline points="178,232 198,208 214,196" stroke="var(--line-strong)" strokeWidth="1.2" />
        <circle cx="214" cy="196" r="2.6" fill="var(--ws-accent)" opacity="0.85" />
        <polyline points="354,225 380,240 400,246" stroke="var(--line-strong)" strokeWidth="1.1" />
        <circle cx="400" cy="246" r="2.2" fill="var(--ws-accent)" opacity="0.75" />
      </g>

      {/* Far Pair of Wings (3/4 background perspective) */}
      <g opacity="0.68">
        <path
          d="M286 154 L388 86 L422 92 L404 114 L304 162 Z"
          fill={`url(#${bandGradId})`}
          stroke="var(--ws-accent)"
          strokeWidth="1.1"
        />
        <path d="M342 117 L362 104 L374 123 L354 134 Z" fill="var(--text)" fillOpacity="0.34" />
        <path d="M380 91 L398 88 L411 104 L392 112 Z" fill="var(--text)" fillOpacity="0.32" />
        <path
          d="M294 166 L388 134 L412 146 L388 164 L304 174 Z"
          fill={`url(#${bandGradId})`}
          stroke="var(--ws-accent)"
          strokeWidth="1.0"
        />
        <path d="M348 148 L368 141 L374 159 L354 164 Z" fill="var(--text)" fillOpacity="0.32" />
      </g>

      {/* Far Legs (3 legs) */}
      <g stroke="var(--muted)" strokeWidth="1.35" strokeLinecap="round" strokeLinejoin="round" opacity="0.78">
        <polyline points="282,174 304,202 324,225" />
        <polyline points="264,178 268,208 278,229" />
        <polyline points="246,178 228,206 212,229" />
      </g>

      {/* Segmented Abdomen + Male Scorpion Tail curving upward */}
      <g>
        <path
          d="M248 176 L216 190 L184 188 L160 166 L156 130 L174 102 L202 96"
          stroke="var(--ws-accent)"
          strokeWidth="2.2"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        {/* Abdomen faceted plates */}
        <polygon
          points="248,168 224,178 228,191 251,182"
          fill="var(--surface-solid)"
          stroke="var(--ws-accent)"
          strokeWidth="1.15"
        />
        <polygon
          points="222,179 196,184 199,195 225,191"
          fill="var(--surface-solid)"
          stroke="var(--ws-accent)"
          strokeWidth="1.15"
        />
        <polygon
          points="194,183 170,176 174,188 197,194"
          fill="var(--surface-solid)"
          stroke="var(--ws-accent)"
          strokeWidth="1.15"
        />
        {/* Bulbous male genital clasper (epandrium) */}
        <polygon
          points="186,88 212,84 224,99 210,114 190,106"
          fill="var(--primary-bg)"
          fillOpacity="0.45"
          stroke="var(--ws-accent)"
          strokeWidth="1.5"
        />
        <polyline points="218,100 236,108" stroke="var(--text-2)" strokeWidth="1.8" strokeLinecap="round" />
        <circle cx="206" cy="99" r="3" fill="var(--ws-accent)" />
      </g>

      {/* Faceted Thorax */}
      <g>
        <polygon
          points="248,158 278,146 302,160 294,182 260,184 244,172"
          fill="var(--surface-solid)"
          stroke="var(--ws-accent)"
          strokeWidth="1.5"
          strokeLinejoin="round"
        />
        <polygon
          points="262,155 286,158 279,174 258,171"
          fill="var(--ws-accent)"
          fillOpacity="0.24"
          stroke="var(--text-2)"
          strokeWidth="0.9"
        />
      </g>

      {/* Head, Compound Eye, Elongated Downward Rostrum & Twin Long Antennae */}
      <g>
        {/* Twin long sweeping antennae */}
        <path
          d="M306 146 Q336 96 388 68"
          stroke="var(--ws-accent)"
          strokeWidth="1.4"
          strokeLinecap="round"
        />
        <path
          d="M312 150 Q352 108 422 86"
          stroke="var(--text-2)"
          strokeWidth="1.15"
          strokeLinecap="round"
          opacity="0.88"
        />
        <circle cx="388" cy="68" r="2.2" fill="var(--ws-accent)" />
        <circle cx="422" cy="86" r="2" fill="var(--text-2)" />

        {/* Faceted Head & Eye */}
        <polygon
          points="296,148 314,144 322,158 310,168 296,162"
          fill="var(--surface-solid)"
          stroke="var(--ws-accent)"
          strokeWidth="1.4"
        />
        <circle cx="310" cy="153" r="4.6" fill="var(--primary-bg)" fillOpacity="0.58" stroke="var(--text-2)" strokeWidth="1" />

        {/* Elongated downward-pointing rostrum (beak) */}
        <polygon
          points="310,164 321,163 336,214 329,217 314,174"
          fill="var(--surface-solid)"
          stroke="var(--ws-accent)"
          strokeWidth="1.35"
          strokeLinejoin="round"
        />
        <line x1="317" y1="168" x2="332" y2="213" stroke="var(--text-2)" strokeWidth="0.9" opacity="0.72" />
        <circle cx="332" cy="215" r="2" fill="var(--ws-accent)" />
      </g>

      {/* Near Legs (3 jointed legs gripping twig) */}
      <g stroke="var(--text-2)" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
        <polyline points="292,174 312,204 338,224" />
        <polyline points="274,179 278,210 292,229" />
        <polyline points="256,181 232,208 214,233" />
        <circle cx="312" cy="204" r="2.2" fill="var(--ws-accent)" stroke="none" />
        <circle cx="278" cy="210" r="2.2" fill="var(--ws-accent)" stroke="none" />
        <circle cx="232" cy="208" r="2.2" fill="var(--ws-accent)" stroke="none" />
        <circle cx="338" cy="224" r="1.8" fill="var(--text-2)" stroke="none" />
        <circle cx="292" cy="229" r="1.8" fill="var(--text-2)" stroke="none" />
        <circle cx="214" cy="233" r="1.8" fill="var(--text-2)" stroke="none" />
      </g>

      {/* Near Wings (Fore + Hind with dark transverse bands & glowing vein nodes) */}
      <g>
        {/* Near Forewing */}
        <path
          d="M270 152 L176 74 L106 80 L88 100 L132 126 L264 162 Z"
          fill={`url(#${bandGradId})`}
          stroke="var(--ws-accent)"
          strokeWidth="1.5"
          strokeLinejoin="round"
        />
        {/* Transverse dark bands */}
        <path d="M204 97 L176 74 L156 76 L184 106 L170 134 L198 142 Z" fill="var(--text)" fillOpacity="0.38" />
        <path d="M138 77 L110 80 L94 96 L118 114 L144 106 Z" fill="var(--text)" fillOpacity="0.38" />
        {/* Veins */}
        <path
          d="M266 156 L108 88 M262 159 L130 116 M214 108 L202 140 M162 90 L148 122"
          stroke="var(--text-2)"
          strokeWidth="0.9"
          opacity="0.72"
        />
        <circle cx="204" cy="114" r="2.8" fill="var(--ws-accent)" />
        <circle cx="144" cy="98" r="2.4" fill="var(--ws-accent)" />

        {/* Near Hindwing */}
        <path
          d="M262 163 L156 146 L104 164 L118 186 L184 184 L258 171 Z"
          fill={`url(#${bandGradId})`}
          stroke="var(--ws-accent)"
          strokeWidth="1.35"
          strokeLinejoin="round"
        />
        <path d="M196 152 L170 148 L164 183 L188 182 Z" fill="var(--text)" fillOpacity="0.36" />
        <path d="M142 152 L114 160 L124 184 L146 183 Z" fill="var(--text)" fillOpacity="0.34" />
        <path d="M254 167 L118 170" stroke="var(--text-2)" strokeWidth="0.85" opacity="0.65" />
        <circle cx="174" cy="167" r="2.4" fill="var(--ws-accent)" />
      </g>
    </svg>
  );
}
