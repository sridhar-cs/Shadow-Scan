import React, { useEffect, useRef } from "react";

function playCinematicIntroAudio() {
  const AudioCtx = window.AudioContext || window.webkitAudioContext;
  if (!AudioCtx) return null;

  const ctx = new AudioCtx();
  if (ctx.state === "suspended") {
    ctx.resume().catch(() => {});
  }

  const now = ctx.currentTime;
  const master = ctx.createGain();
  master.gain.setValueAtTime(0.001, now);
  master.gain.exponentialRampToValueAtTime(0.55, now + 0.35);
  master.gain.setValueAtTime(0.55, now + 3.15);
  master.gain.exponentialRampToValueAtTime(0.0001, now + 3.9);
  master.connect(ctx.destination);

  // 1. Black Screen (0.0s): Subtle atmospheric sub-drone
  const drone = ctx.createOscillator();
  const droneGain = ctx.createGain();
  drone.type = "sine";
  drone.frequency.setValueAtTime(55, now);
  droneGain.gain.setValueAtTime(0.25, now);
  droneGain.gain.exponentialRampToValueAtTime(0.001, now + 3.85);
  drone.connect(droneGain).connect(master);
  drone.start(now);
  drone.stop(now + 3.9);

  // 2. Logo Appearance (0.4s): Cinematic synth pad rise (A minor 9th)
  [110, 164.81, 220, 261.63, 329.63].forEach((freq) => {
    const osc = ctx.createOscillator();
    const g = ctx.createGain();
    osc.type = "triangle";
    osc.frequency.setValueAtTime(freq, now + 0.4);
    g.gain.setValueAtTime(0.001, now + 0.4);
    g.gain.exponentialRampToValueAtTime(0.06, now + 1.6);
    g.gain.exponentialRampToValueAtTime(0.001, now + 3.85);
    osc.connect(g).connect(master);
    osc.start(now + 0.4);
    osc.stop(now + 3.9);
  });

  // 3. Neon Light Arc (0.5s): Smooth magical whoosh (filtered noise)
  const bufferSize = ctx.sampleRate * 1.5;
  const noiseBuffer = ctx.createBuffer(1, bufferSize, ctx.sampleRate);
  const output = noiseBuffer.getChannelData(0);
  for (let i = 0; i < bufferSize; i++) {
    output[i] = Math.random() * 2 - 1;
  }
  const whiteNoise = ctx.createBufferSource();
  whiteNoise.buffer = noiseBuffer;
  const filter = ctx.createBiquadFilter();
  filter.type = "bandpass";
  filter.frequency.setValueAtTime(300, now + 0.5);
  filter.frequency.exponentialRampToValueAtTime(2400, now + 1.85);
  filter.Q.value = 3.5;
  const noiseGain = ctx.createGain();
  noiseGain.gain.setValueAtTime(0.001, now + 0.5);
  noiseGain.gain.exponentialRampToValueAtTime(0.18, now + 1.2);
  noiseGain.gain.exponentialRampToValueAtTime(0.001, now + 2.0);
  whiteNoise.connect(filter).connect(noiseGain).connect(master);
  whiteNoise.start(now + 0.5);
  whiteNoise.stop(now + 2.0);

  // 4. Logo Glow (1.85s): Deep cinematic bass impact + crystalline accent
  const impact = ctx.createOscillator();
  const impactGain = ctx.createGain();
  impact.type = "sine";
  impact.frequency.setValueAtTime(95, now + 1.85);
  impact.frequency.exponentialRampToValueAtTime(36, now + 2.55);
  impactGain.gain.setValueAtTime(0.6, now + 1.85);
  impactGain.gain.exponentialRampToValueAtTime(0.001, now + 2.7);
  impact.connect(impactGain).connect(master);
  impact.start(now + 1.85);
  impact.stop(now + 2.75);

  const chime = ctx.createOscillator();
  const chimeGain = ctx.createGain();
  chime.type = "sine";
  chime.frequency.setValueAtTime(880, now + 1.88);
  chimeGain.gain.setValueAtTime(0.12, now + 1.88);
  chimeGain.gain.exponentialRampToValueAtTime(0.001, now + 2.9);
  chime.connect(chimeGain).connect(master);
  chime.start(now + 1.88);
  chime.stop(now + 2.95);

  // 5. Shadow Scanning Effect (2.75s): Futuristic scanning sweep
  const scanOsc = ctx.createOscillator();
  const scanGain = ctx.createGain();
  scanOsc.type = "sine";
  scanOsc.frequency.setValueAtTime(520, now + 2.75);
  scanOsc.frequency.exponentialRampToValueAtTime(1650, now + 3.45);
  scanGain.gain.setValueAtTime(0.001, now + 2.75);
  scanGain.gain.exponentialRampToValueAtTime(0.09, now + 3.05);
  scanGain.gain.exponentialRampToValueAtTime(0.001, now + 3.6);
  scanOsc.connect(scanGain).connect(master);
  scanOsc.start(now + 2.75);
  scanOsc.stop(now + 3.65);

  return ctx;
}

export default function CinematicIntro({ onComplete }) {
  const audioStartedRef = useRef(false);

  useEffect(() => {
    let audioCtx = null;
    if (!audioStartedRef.current) {
      audioStartedRef.current = true;
      try {
        audioCtx = playCinematicIntroAudio();
      } catch {
        // Gracefully ignore if browser blocks autoplay before user gesture
      }
    }

    const timer = setTimeout(() => {
      if (audioCtx && audioCtx.state !== "closed") {
        audioCtx.close().catch(() => {});
      }
      onComplete();
    }, 3900);

    return () => {
      clearTimeout(timer);
      if (audioCtx && audioCtx.state !== "closed") {
        audioCtx.close().catch(() => {});
      }
    };
  }, [onComplete]);

  return (
    <div
      className="fixed inset-0 z-50 bg-black flex items-center justify-center overflow-hidden select-none animate-intro-exit"
      aria-label="Shadow-Scan Intro"
    >
      {/* Subtle purple & blue ambient reflection */}
      <div
        className="absolute w-[520px] h-[220px] rounded-full blur-[90px] opacity-35 pointer-events-none"
        style={{
          background:
            "radial-gradient(circle, rgba(139,92,246,0.55) 0%, rgba(59,130,246,0.3) 50%, rgba(0,0,0,0) 80%)",
        }}
      />

      {/* Stage 2 & 3: SVG Neon Arc + Shadow-Scan Logo Reveal */}
      <div className="relative flex flex-col items-center justify-center px-6">
        <div className="relative w-[320px] sm:w-[480px] md:w-[560px]">
          <svg
            viewBox="0 0 600 180"
            className="w-full h-auto overflow-visible"
            role="img"
            aria-label="Shadow-Scan"
          >
            <defs>
              <linearGradient id="purpleArcGrad" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stopColor="#3b82f6" stopOpacity="0.1" />
                <stop offset="35%" stopColor="#8b5cf6" stopOpacity="0.95" />
                <stop offset="70%" stopColor="#c084fc" stopOpacity="1" />
                <stop offset="100%" stopColor="#38bdf8" stopOpacity="0.2" />
              </linearGradient>
              <filter id="neonGlow" x="-20%" y="-20%" width="140%" height="140%">
                <feGaussianBlur stdDeviation="4" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            </defs>

            {/* Glowing Purple Light Arc */}
            <path
              d="M 55 118 Q 300 8 545 112"
              fill="none"
              stroke="url(#purpleArcGrad)"
              strokeWidth="3.5"
              strokeLinecap="round"
              filter="url(#neonGlow)"
              className="animate-arc-draw"
            />

            {/* Neon Light-Drawing Text: Shadow-Scan */}
            <text
              x="300"
              y="112"
              textAnchor="middle"
              fontFamily="Inter, system-ui, -apple-system, sans-serif"
              fontWeight="700"
              fontSize="58"
              letterSpacing="2"
              stroke="#a855f7"
              strokeWidth="1.4"
              filter="url(#neonGlow)"
              className="animate-text-draw"
            >
              Shadow-Scan
            </text>
          </svg>

          {/* Stage 3: Light Sweep Across Logo */}
          <div className="absolute inset-0 overflow-hidden pointer-events-none">
            <div
              className="w-24 h-full opacity-0 animate-light-sweep"
              style={{
                background:
                  "linear-gradient(90deg, transparent, rgba(192,132,252,0.45), rgba(255,255,255,0.6), transparent)",
              }}
            />
          </div>
        </div>

        {/* Subtle reflection beneath logo */}
        <div
          className="w-64 sm:w-96 h-1 rounded-full mt-1 opacity-50 blur-[2px]"
          style={{
            background:
              "linear-gradient(90deg, transparent, rgba(139,92,246,0.7), rgba(59,130,246,0.7), transparent)",
          }}
        />
      </div>

      {/* Stage 4: Horizontal Shadow Scanning Light Beam */}
      <div
        className="absolute left-0 right-0 h-1.5 opacity-0 pointer-events-none animate-scan-beam"
        style={{
          background:
            "linear-gradient(90deg, transparent 0%, rgba(56,189,248,0.8) 25%, rgba(192,132,252,1) 50%, rgba(56,189,248,0.8) 75%, transparent 100%)",
          boxShadow: "0 0 28px 6px rgba(168, 85, 247, 0.75)",
        }}
      />
    </div>
  );
}
