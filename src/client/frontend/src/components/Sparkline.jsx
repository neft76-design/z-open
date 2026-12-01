import React from 'react'

const STROKE_MAP = {
  cyan: '#22d3ee',
  violet: '#a78bfa',
  emerald: '#34d399',
  amber: '#fbbf24',
}

export default function Sparkline({ points = [], color = 'cyan' }) {
  const safe = points.length >= 2 ? points : [0, 0, 0, 0]
  const w = 160
  const h = 34
  const max = Math.max(10, ...safe)
  const coords = safe.map((v, i) => {
    const x = (i / (safe.length - 1)) * w
    const y = h - 4 - ((v / max) * (h - 8))
    return `${x.toFixed(1)},${y.toFixed(1)}`
  })
  const poly = coords.join(' ')
  const area = `0,${h} ${poly} ${w},${h}`
  const stroke = STROKE_MAP[color] || STROKE_MAP.cyan
  const gradId = `sp-${color}`

  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-9 overflow-visible">
      <defs>
        <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={stroke} stopOpacity="0.35" />
          <stop offset="100%" stopColor={stroke} stopOpacity="0.01" />
        </linearGradient>
      </defs>
      <polygon points={area} fill={`url(#${gradId})`} />
      <polyline
        fill="none"
        stroke={stroke}
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        points={poly}
      />
    </svg>
  )
}
