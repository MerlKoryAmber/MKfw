// Строка списка открывается щелчком в любом месте: внутри tr.row-link один .row-open (ссылка или кнопка), он и делает работу (образец — MKMG).
// Ячейка со своими кнопками или галочками — td.row-own: промах мимо кнопки строку не открывает.
(function () {
  "use strict";
  var own = "a, button, input, select, textarea, label, .row-own";
  function openRow(ev) {
    var tr = ev.target.closest("tr.row-link"), to = tr && tr.querySelector(".row-open");
    // имя в строке — кнопка с data-href: Ctrl и средняя кнопка открывают новую вкладку, обычный щелчок остаётся ей
    var name = to && to.dataset.href && ev.target.closest(".row-open") === to && (ev.button === 1 || ev.ctrlKey || ev.metaKey || ev.shiftKey);
    if (!to || ev.button > 1 || (!name && ev.target.closest(own))) { return; }
    var sel = window.getSelection();
    if (!ev.shiftKey && !sel.isCollapsed && sel.containsNode(tr, true)) { return; } // копируют кусок текста
    var href = to.href || to.dataset.href;
    if (href && (ev.button === 1 || ev.ctrlKey || ev.metaKey || ev.shiftKey)) { ev.stopImmediatePropagation(); window.open(href, "_blank"); return; }
    if (ev.button === 0) { to.click(); }
  }
  document.addEventListener("click", openRow, true); // раньше Blazor: он откроет бокс
  document.addEventListener("auxclick", openRow);
  // средняя кнопка в прокручиваемом списке иначе включает прокрутку вместо щелчка
  document.addEventListener("mousedown", function (ev) {
    var tr = ev.button === 1 && !ev.target.closest(own) && ev.target.closest("tr.row-link");
    if (tr && tr.querySelector("a.row-open, .row-open[data-href]")) { ev.preventDefault(); }
  });
  // Esc закрывает верхнее окно: кнопка с data-esc, последняя в разметке, — самая верхняя
  document.addEventListener("keydown", function (ev) {
    if (ev.key !== "Escape" || ev.isComposing || ev.repeat || ev.defaultPrevented) { return; }
    var all = document.querySelectorAll("[data-esc]"), top = all[all.length - 1];
    if (top) { ev.preventDefault(); top.click(); }
  });
  window.mkfw = window.mkfw || {};
  // адрес карточки без перехода: список под боксом не перечитывается и не прокручивается
  window.mkfw.setUrl = function (url) { history.replaceState(history.state, "", url); };
})();