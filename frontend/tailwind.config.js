/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        konan: {
          purple: "#7653C7",
          purpleHover: "#6344B0",
          lavender: "#B69AE8",
          cyan: "#0EA5E9",
          orange: "#EA580C",
          lime: "#16A34A",
          yellow: "#D97706",
          red: "#DC2626",
          dark: "#1E1B2E",
          bg: "#F8FAFC",
          darkBg: "#0F1420",
        },
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "-apple-system", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      animation: {
        "pulse-slow": "pulse 3s cubic-bezier(0.4, 0, 0.6, 1) infinite",
        "slide-in": "slideIn 0.25s ease-out forwards",
      },
      keyframes: {
        slideIn: {
          "0%": { opacity: "0", transform: "translateY(8px)" },
          "100%": { opacity: "1", transform: "translateY(0)" },
        },
      },
    },
  },
  plugins: [],
};
