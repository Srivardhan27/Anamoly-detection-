import React from 'react';

export const RiskScoreGauge = ({ score = 0, size = "md" }) => {
  const normalizedScore = Math.min(100, Math.max(0, score));

  let colorClass = "text-emerald-400 border-emerald-500/40 shadow-glow-green";
  if (normalizedScore >= 76) colorClass = "text-rose-500 border-rose-500/40 shadow-glow-red";
  else if (normalizedScore >= 51) colorClass = "text-amber-400 border-amber-500/40 shadow-glow-amber";
  else if (normalizedScore >= 26) colorClass = "text-yellow-400 border-yellow-500/40";

  const sizeClasses = size === "sm" ? "w-10 h-10 text-sm" : size === "lg" ? "w-24 h-24 text-2xl font-bold" : "w-14 h-14 text-lg font-bold";

  return (
    <div className={`relative flex items-center justify-center rounded-full border-2 bg-slate-900/90 font-mono tracking-tight ${colorClass} ${sizeClasses}`}>
      {normalizedScore}
    </div>
  );
};

export default RiskScoreGauge;
