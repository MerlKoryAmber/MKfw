// Строка списка открывается щелчком в любом месте: внутри tr.row-link один .row-open (ссылка или кнопка), он и делает работу (образец — MKMG).
// Ячейка со своими кнопками или галочками — td.row-own: промах мимо кнопки строку не открывает.
(function () {
  "use strict";
  var own = "a, button, input, select, textarea, label, .row-own";
  function openRow(ev) {
    var tr = ev.target.closest("tr.row-link"), to = tr && tr.querySelector(".row-open");
    if (!to || ev.button > 1 || ev.target.closest(own)) { return; }
    var sel = window.getSelection();
    if (!ev.shiftKey && !sel.isCollapsed && sel.containsNode(tr, true)) { return; } // копируют кусок текста
    if (to.href && (ev.button === 1 || ev.ctrlKey || ev.metaKey || ev.shiftKey)) { window.open(to.href, "_blank"); return; }
    if (ev.button === 0) { to.click(); }
  }
  document.addEventListener("click", openRow);
  document.addEventListener("auxclick", openRow);
  // средняя кнопка в прокручиваемом списке иначе включает прокрутку вместо щелчка
  document.addEventListener("mousedown", function (ev) {
    var tr = ev.button === 1 && !ev.target.closest(own) && ev.target.closest("tr.row-link");
    if (tr && tr.querySelector("a.row-open")) { ev.preventDefault(); }
  });
})();