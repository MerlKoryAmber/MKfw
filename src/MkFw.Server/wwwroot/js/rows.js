// Строка списка открывается щелчком в любом месте: внутри tr.row-link один a.row-open, он и делает работу (образец — MKMG).
(function () {
  "use strict";
  var own = "a, button, input, select, textarea, label";
  function openRow(ev) {
    var tr = ev.target.closest("tr.row-link"), to = tr && tr.querySelector("a.row-open");
    if (!to || ev.button > 1 || ev.target.closest(own)) { return; }
    var sel = window.getSelection();
    if (!ev.shiftKey && !sel.isCollapsed && sel.containsNode(tr, true)) { return; } // копируют кусок текста
    if (ev.button === 1 || ev.ctrlKey || ev.metaKey || ev.shiftKey) { window.open(to.href, "_blank"); return; }
    to.click();
  }
  document.addEventListener("click", openRow);
  document.addEventListener("auxclick", openRow);
  // средняя кнопка в прокручиваемом списке иначе включает прокрутку вместо щелчка
  document.addEventListener("mousedown", function (ev) {
    var tr = ev.button === 1 && !ev.target.closest(own) && ev.target.closest("tr.row-link");
    if (tr && tr.querySelector("a.row-open")) { ev.preventDefault(); }
  });
})();