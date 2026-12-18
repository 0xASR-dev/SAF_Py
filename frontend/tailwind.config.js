/** @type {import('tailwindcss').Config} */
// Utility colors are remapped onto the app's own tokens (src/style.css :root),
// so `text-slate-400`, `text-red-400`, `bg-primary-600` etc. match the shell.
export default {
    content: [
        "./index.html",
        "./src/**/*.{vue,js,ts,jsx,tsx}",
    ],
    theme: {
        extend: {
            fontFamily: {
                sans: ['Inter', '-apple-system', 'BlinkMacSystemFont', '"Segoe UI"', 'sans-serif'],
            },
            colors: {
                primary: {
                    300: '#a9c3f2',
                    400: '#8aaeee',
                    500: '#5888e4',
                    600: '#4779d8',
                    700: '#3a66bd',
                },
                slate: {
                    300: '#c3cad5',
                    400: '#a4adba',
                    500: '#7d8797',
                    600: '#3b4351',
                    700: '#252d38',
                    800: '#191f29',
                    900: '#11161d',
                },
                red: { 400: '#ea8b95', 500: '#d85b67' },
                orange: { 400: '#dfac68', 500: '#c98a3e' },
                yellow: { 400: '#dacb72', 500: '#bfa94a' },
                green: { 400: '#7cc08f', 500: '#52a66d' },
                blue: { 400: '#91b4e8', 500: '#4779d8' },
                dark: {
                    200: '#0b0f14',
                },
            },
        },
    },
    plugins: [],
}
