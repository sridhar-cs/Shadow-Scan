import React, { useEffect, useRef } from "react";

export default function CyberBackground() {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    let animId;
    let width = (canvas.width = window.innerWidth);
    let height = (canvas.height = window.innerHeight);

    const mouse = { x: -1000, y: -1000 };
    const handleMouseMove = (e) => {
      mouse.x = e.clientX;
      mouse.y = e.clientY;
    };
    const handleResize = () => {
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
    };

    window.addEventListener("mousemove", handleMouseMove);
    window.addEventListener("resize", handleResize);

    let angle = 0;
    let frame = 0;

    // Aviation-style radar target blip that cycles: Scanning -> Detected -> Cleared
    let blip = {
      distRatio: 0.52,
      angle: 1.1,
      detected: false,
      detectLife: 0,
      cycleMode: "DETECT", // alternates between DETECT and CLEAR
    };

    const draw = () => {
      frame++;
      ctx.clearRect(0, 0, width, height);

      const cx = width * 0.55;
      const cy = height * 0.52;
      const maxR = Math.min(width, height) * 0.44;

      // 1. Subtle cockpit grid
      ctx.strokeStyle = "rgba(6, 182, 212, 0.03)";
      ctx.lineWidth = 1;
      const grid = 56;
      for (let x = 0; x < width; x += grid) {
        ctx.beginPath();
        ctx.moveTo(x, 0);
        ctx.lineTo(x, height);
        ctx.stroke();
      }
      for (let y = 0; y < height; y += grid) {
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(width, y);
        ctx.stroke();
      }

      // 2. Concentric Radar Range Rings
      [0.25, 0.5, 0.75, 1].forEach((r) => {
        ctx.strokeStyle = "rgba(6, 182, 212, 0.10)";
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.arc(cx, cy, maxR * r, 0, Math.PI * 2);
        ctx.stroke();
      });

      // Crosshair axes
      ctx.strokeStyle = "rgba(6, 182, 212, 0.08)";
      ctx.beginPath();
      ctx.moveTo(cx - maxR, cy);
      ctx.lineTo(cx + maxR, cy);
      ctx.moveTo(cx, cy - maxR);
      ctx.lineTo(cx, cy + maxR);
      ctx.stroke();

      // Degree ticks around outer ring
      for (let deg = 0; deg < 360; deg += 15) {
        const rad = (deg * Math.PI) / 180;
        const inner = deg % 45 === 0 ? maxR - 10 : maxR - 5;
        ctx.strokeStyle = "rgba(6, 182, 212, 0.16)";
        ctx.beginPath();
        ctx.moveTo(cx + Math.cos(rad) * inner, cy + Math.sin(rad) * inner);
        ctx.lineTo(cx + Math.cos(rad) * maxR, cy + Math.sin(rad) * maxR);
        ctx.stroke();
      }

      // 3. Rotating Radar Sweep + Phosphor Trail
      const prevAngle = angle;
      angle = (angle + 0.022) % (Math.PI * 2);

      // Wrap-around: switch between DETECT and CLEAR cycles
      if (angle < prevAngle) {
        if (blip.cycleMode === "DETECT") {
          blip.cycleMode = "CLEAR";
          blip.detected = false;
        } else {
          blip.cycleMode = "DETECT";
          blip.distRatio = 0.3 + Math.random() * 0.55;
          blip.angle = Math.random() * Math.PI * 2;
          blip.detected = false;
          blip.detectLife = 0;
        }
      }

      // Draw fading sweep wedge
      const trailSteps = 18;
      for (let i = 0; i < trailSteps; i++) {
        const a1 = angle - (i * 0.035);
        const a2 = angle - ((i + 1) * 0.035);
        const alpha = (1 - i / trailSteps) * 0.14;
        ctx.fillStyle = `rgba(6, 182, 212, ${alpha})`;
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.arc(cx, cy, maxR, a2, a1);
        ctx.closePath();
        ctx.fill();
      }

      // Crisp radar sweep line
      ctx.strokeStyle = "rgba(34, 211, 238, 0.55)";
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.lineTo(cx + Math.cos(angle) * maxR, cy + Math.sin(angle) * maxR);
      ctx.stroke();

      // 4. Target Detection Logic
      if (blip.cycleMode === "DETECT") {
        const diff = Math.abs(angle - blip.angle);
        if (diff < 0.06) {
          blip.detected = true;
          blip.detectLife = 1.0;
        }
      }

      if (blip.detected && blip.detectLife > 0) {
        const bx = cx + Math.cos(blip.angle) * (maxR * blip.distRatio);
        const by = cy + Math.sin(blip.angle) * (maxR * blip.distRatio);

        // Expanding lock-on ripple
        const rippleR = (1 - blip.detectLife) * 38 + 6;
        ctx.strokeStyle = `rgba(244, 63, 94, ${blip.detectLife * 0.85})`;
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.arc(bx, by, rippleR, 0, Math.PI * 2);
        ctx.stroke();

        // Target core blip
        ctx.fillStyle = `rgba(244, 63, 94, ${blip.detectLife})`;
        ctx.beginPath();
        ctx.arc(bx, by, 4.5, 0, Math.PI * 2);
        ctx.fill();

        // Target bracket + label
        ctx.fillStyle = `rgba(251, 113, 133, ${blip.detectLife * 0.9})`;
        ctx.font = "11px monospace";
        ctx.fillText("TARGET DETECTED", bx + 12, by - 6);

        blip.detectLife = Math.max(0, blip.detectLife - 0.0055);
      }

      // 5. Interactive Mouse Reticle
      if (mouse.x > 0 && mouse.y > 0) {
        ctx.strokeStyle = "rgba(168, 85, 247, 0.25)";
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.arc(mouse.x, mouse.y, 14, 0, Math.PI * 2);
        ctx.stroke();
      }

      // 6. Radar Status Readout
      ctx.font = "11px monospace";
      if (blip.detected && blip.detectLife > 0.2) {
        ctx.fillStyle = "rgba(251, 113, 133, 0.7)";
        ctx.fillText("RADAR: ANOMALY DETECTED", cx - maxR, cy - maxR + 14);
      } else if (blip.cycleMode === "CLEAR" && frame % 120 < 90) {
        ctx.fillStyle = "rgba(52, 211, 153, 0.55)";
        ctx.fillText("RADAR: SECTOR CLEAR", cx - maxR, cy - maxR + 14);
      } else {
        ctx.fillStyle = "rgba(34, 211, 238, 0.55)";
        ctx.fillText("RADAR: SCANNING...", cx - maxR, cy - maxR + 14);
      }

      animId = requestAnimationFrame(draw);
    };

    draw();

    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener("mousemove", handleMouseMove);
      window.removeEventListener("resize", handleResize);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      className="fixed inset-0 pointer-events-none z-0"
      aria-hidden="true"
    />
  );
}
