// Trace: маскот-бладхаунд, картинка змінюється залежно від стану аналізу.
// Стани: idle, sniffing, critical, medium, clean, error (файли static/mascot/<стан>.webp).
(function () {
  const h = React.createElement;

  const STATES = {
    idle:     { ring: "#4CD3A6", title: "Готовий до сліду", text: "Вставте логи, і я візьму слід." },
    sniffing: { ring: "#6C4AB6", title: "Винюхую слід…", text: "Перебираю алерти, відсіюю шум, шукаю ланцюжок атаки." },
    critical: { ring: "#FF4D5E", title: "Знайшов атаку!", text: "Критичний інцидент. Рішення за аналітиком, деталі нижче." },
    medium:   { ring: "#F5C542", title: "Щось підозріле", text: "Низький або середній ризик. Варто глянути." },
    clean:    { ring: "#4CD3A6", title: "Слід чистий", text: "Атак не знайдено, лише шум." },
    error:    { ring: "#FF4D5E", title: "Не можу взяти слід", text: "Логи порожні або нерозпізнані. Перевірте формат." },
  };

  // Підвантажуємо всі кадри заздалегідь, щоб зміна стану була миттєвою.
  Object.keys(STATES).forEach((k) => { const i = new Image(); i.src = "mascot/" + k + ".webp"; });

  function Mascot({ state }) {
    const st = STATES[state] || STATES.idle;
    return h("div", { className: "flex lg:flex-col items-center gap-4 lg:gap-0 text-left lg:text-center w-full" },
      h("div", { className: "relative shrink-0 aspect-square w-28 sm:w-40 lg:w-64" },
        h("div", { className: "absolute inset-0 rounded-full trace-ring", style: { background: `radial-gradient(circle, ${st.ring}40 0%, ${st.ring}14 55%, transparent 70%)` } }),
        h("img", { key: state, src: "mascot/" + state + ".webp", alt: "Бладхаунд: " + st.title,
          className: "relative w-full h-full object-contain trace-in " + (state === "sniffing" ? "trace-sniff" : state === "critical" ? "trace-bark" : "") })),
      h("div", { className: "min-w-0" },
        h("div", { className: "lg:mt-3 font-bold text-base sm:text-lg", style: { color: st.ring } }, st.title),
        h("div", { className: "text-xs sm:text-sm text-slate-400 lg:max-w-[16rem] lg:mx-auto" }, st.text)));
  }

  window.TraceMascot = Mascot;
})();
