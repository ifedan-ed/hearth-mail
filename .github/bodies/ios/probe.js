(function () {
  var name = location.pathname.split('/').pop();
  var y = /[?&]y=(\d+)/.exec(location.search);
  function measure() {
    var boxes = [], n = 0;
    var walker = document.createTreeWalker(document.body || document.documentElement, NodeFilter.SHOW_TEXT);
    for (var node = walker.nextNode(); node; node = walker.nextNode()) {
      if (!node.textContent.trim() || node.parentNode.nodeName === 'SCRIPT') continue;
      n++;
      var range = document.createRange();
      range.selectNodeContents(node);
      var rects = range.getClientRects();
      for (var i = 0; i < rects.length; i++) {
        var r = rects[i];
        if (r.width > 1 && r.height > 1) boxes.push({ n: n, x: r.left, y: r.top + window.scrollY, w: r.width, h: r.height });
      }
    }
    var overlaps = [];
    for (var i = 0; i < boxes.length; i++) for (var j = i + 1; j < boxes.length; j++) {
      var a = boxes[i], b = boxes[j];
      if (a.n === b.n) continue;
      var w = Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x);
      var h = Math.min(a.y + a.h, b.y + b.h) - Math.max(a.y, b.y);
      if (w > 0 && h > 0 && w * h > Math.min(a.w * a.h, b.w * b.h) / 3) overlaps.push(Math.round(Math.min(a.y, b.y)));
    }
    return { page: name, compat: document.compatMode, width: window.innerWidth, height: document.documentElement.scrollHeight,
      overlaps: overlaps.length, firstOverlap: overlaps.length ? Math.min.apply(null, overlaps) : null, ua: navigator.userAgent };
  }
  window.addEventListener('load', function () {
    if (y) { window.scrollTo(0, +y[1]); return; }
    var report = measure();
    var xhr = new XMLHttpRequest();
    xhr.open('POST', '/report');
    xhr.send(JSON.stringify(report));
  });
})();
