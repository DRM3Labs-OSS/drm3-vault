// Static HTML shell for the localhost DRM3 Vault Inspector (strict CSP: zero inline scripts or styles).

export const UI_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>DRM3 Vault</title>
  <link rel="stylesheet" href="/style.css" />
</head>
<body>
  <header class="topbar">
    <div class="topbar-row">
      <div class="brand">
        <span class="brand-mark" aria-hidden="true">
          <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 3072 3072" role="img" aria-label="drm3-vault (DRM3 open source)">
<path fill="#f4f1e8" d="M0,0 L99,0 L134,2 L177,6 L219,12 L254,19 L302,31 L338,43 L359,51 L382,61 L412,76 L429,86 L448,98 L459,106 L476,119 L486,128 L494,135 L511,151 L520,161 L529,171 L540,185 L552,202 L563,220 L575,242 L584,262 L592,283 L598,301 L604,325 L610,356 L613,380 L614,395 L614,456 L610,488 L604,517 L596,544 L585,572 L575,592 L565,609 L552,628 L541,642 L532,652 L525,660 L509,676 L501,683 L485,696 L465,710 L441,724 L417,736 L390,747 L369,754 L368,764 L384,768 L420,780 L444,790 L464,799 L484,809 L511,825 L531,839 L544,849 L557,860 L570,872 L582,884 L589,892 L600,905 L612,922 L621,936 L631,954 L641,975 L651,1001 L657,1021 L664,1054 L668,1082 L669,1094 L670,1119 L670,1138 L668,1174 L664,1205 L658,1234 L650,1264 L642,1287 L632,1311 L624,1328 L613,1348 L601,1367 L590,1383 L580,1396 L572,1406 L562,1417 L555,1425 L529,1451 L521,1458 L510,1467 L492,1481 L477,1492 L461,1502 L436,1517 L407,1532 L384,1543 L357,1554 L323,1566 L292,1575 L252,1585 L209,1593 L174,1598 L146,1601 L122,1603 L70,1605 L19,1605 L-47,1602 L-91,1598 L-146,1591 L-186,1584 L-229,1575 L-265,1566 L-293,1558 L-336,1544 L-360,1535 L-389,1523 L-422,1508 L-442,1498 L-464,1486 L-494,1468 L-512,1456 L-513,1453 L-481,1347 L-449,1240 L-416,1130 L-411,1113 L-407,1114 L-389,1127 L-357,1148 L-336,1161 L-315,1173 L-293,1185 L-271,1196 L-247,1207 L-215,1220 L-188,1230 L-152,1241 L-112,1251 L-81,1257 L-45,1262 L-10,1265 L6,1266 L68,1266 L108,1263 L145,1257 L169,1251 L193,1243 L218,1231 L234,1221 L247,1210 L258,1198 L268,1183 L276,1166 L281,1148 L284,1129 L284,1107 L282,1091 L276,1071 L267,1052 L255,1035 L244,1023 L233,1013 L216,1001 L189,987 L169,979 L143,971 L115,965 L80,960 L56,958 L35,957 L-222,956 L-224,684 L-224,617 L-3,616 L35,615 L77,612 L104,608 L129,603 L153,596 L172,589 L191,580 L206,570 L216,562 L227,551 L237,537 L245,520 L249,508 L252,491 L252,461 L249,445 L244,428 L236,412 L227,399 L216,386 L206,377 L190,366 L172,356 L147,346 L122,339 L96,334 L57,330 L-12,330 L-52,333 L-79,336 L-117,342 L-142,347 L-174,355 L-213,367 L-240,377 L-269,389 L-289,398 L-320,413 L-342,425 L-369,440 L-394,455 L-396,451 L-419,370 L-439,298 L-461,220 L-484,138 L-483,135 L-438,112 L-410,99 L-382,86 L-353,74 L-319,61 L-269,44 L-226,32 L-183,22 L-146,15 L-99,8 L-51,3 L-21,1 Z" transform="translate(1451,465)"/>
<path fill="#05A154" d="M0,0 L24,0 L50,3 L62,5 L77,9 L97,16 L117,25 L136,36 L150,46 L163,57 L173,66 L181,74 L190,85 L200,98 L212,117 L223,139 L232,164 L238,190 L241,217 L241,242 L238,269 L233,291 L224,318 L213,341 L201,360 L192,372 L181,385 L162,404 L145,417 L130,427 L103,441 L78,450 L53,456 L39,458 L-16,458 L-39,454 L-60,448 L-79,441 L-95,433 L-113,423 L-131,410 L-141,401 L-149,394 L-159,384 L-168,373 L-178,360 L-190,340 L-202,315 L-210,291 L-215,269 L-218,243 L-218,216 L-215,190 L-210,168 L-202,144 L-193,124 L-180,102 L-171,90 L-162,79 L-150,66 L-137,54 L-120,41 L-99,28 L-76,17 L-60,11 L-37,5 L-14,1 Z" transform="translate(2232,2163)"/>
<path fill="#05A154" d="M0,0 L44,0 L70,4 L89,9 L109,16 L134,28 L150,38 L166,50 L180,62 L193,75 L202,86 L213,101 L222,116 L231,133 L240,156 L246,178 L250,202 L251,213 L251,244 L248,269 L243,291 L235,315 L223,340 L214,355 L204,369 L193,382 L181,395 L173,402 L161,412 L148,421 L133,430 L117,438 L97,446 L77,452 L57,456 L50,457 L-6,457 L-29,453 L-50,447 L-71,439 L-93,428 L-107,419 L-123,407 L-133,398 L-141,391 L-154,377 L-164,364 L-174,349 L-184,331 L-193,311 L-200,289 L-205,267 L-207,252 L-208,237 L-208,219 L-206,197 L-201,171 L-191,141 L-179,116 L-167,97 L-156,83 L-147,73 L-138,63 L-128,54 L-114,43 L-99,33 L-81,23 L-63,15 L-39,7 L-16,2 Z" transform="translate(1514,2164)"/>
<path fill="#05A154" d="M0,0 L44,0 L70,4 L93,10 L114,18 L136,29 L155,41 L171,54 L181,63 L194,76 L203,87 L216,105 L226,123 L235,142 L244,169 L249,193 L251,210 L251,247 L248,270 L242,295 L236,313 L225,337 L213,357 L204,369 L195,380 L183,393 L170,405 L157,415 L142,425 L124,435 L103,444 L85,450 L63,455 L50,457 L-5,457 L-29,453 L-53,446 L-73,438 L-98,425 L-114,414 L-130,401 L-143,389 L-150,381 L-161,368 L-175,347 L-187,324 L-195,305 L-202,281 L-206,259 L-206,198 L-201,172 L-194,149 L-183,124 L-172,105 L-160,88 L-148,74 L-129,55 L-115,44 L-97,32 L-77,21 L-52,11 L-31,5 L-9,1 Z" transform="translate(806,2164)"/>
</svg>
        </span>
        <span class="brand-title">DRM3 Vault</span>
        <span class="stat-pill"><span class="local-dot" aria-hidden="true"></span><span id="hdr-stats">0 scopes · 0 keys</span></span>
        <span id="synthetic-badge" class="pill-tag tone-warn hidden">DEMO STORE</span>
      </div>

      <div class="seg-group" id="view-group" role="tablist" aria-label="Workspace View">
        <button data-view="scopes" class="seg-btn active">Scope Cards</button>
        <button data-view="keys" class="seg-btn">Keys Only</button>
        <button data-view="usage" class="seg-btn">Sync &amp; Usage</button>
      </div>

      <div class="controls">
        <div class="seg-group" id="env-group" aria-label="Environment">
          <button data-env="prod" class="seg-btn active">prod</button>
          <button data-env="local" class="seg-btn">local</button>
        </div>
        <div class="seg-group" id="role-group" aria-label="Simulate Role">
          <button data-role="owner" class="seg-btn active">Owner</button>
          <button data-role="agent" class="seg-btn">AI Agent</button>
          <button data-role="contractor" id="contractor-pill" class="seg-btn hidden">Contractor</button>
        </div>
        <button id="close-btn" class="btn btn-danger">Lock &amp; Exit</button>
      </div>
    </div>

    <div class="subbar">
      <input id="search-input" class="search" type="search" placeholder="Search keys, scopes, workers... ( / )" />
      <div id="sub-filters" class="sub-filters"></div>
    </div>
  </header>

  <main id="workspace" class="workspace">
    <aside id="tree-panel" class="panel tree-panel">
      <div class="panel-head">
        <span class="panel-title">Scopes</span>
        <button id="toggle-all-btn" class="btn btn-ghost">Collapse</button>
      </div>
      <div id="tree-list" class="tree-list"></div>
    </aside>

    <section id="content-panel" class="content-panel">
      <div id="view-head" class="view-head"></div>
      <div id="scope-banner" class="scope-banner hidden"></div>
      <div id="cards-root" class="cards-root"></div>
    </section>
  </main>

  <div id="modal-backdrop" class="modal-backdrop hidden">
    <div class="modal-card" role="dialog" aria-modal="true">
      <form id="edit-form" class="edit-form"></form>
    </div>
  </div>

  <div id="toast-root" class="toast-root" aria-live="polite"></div>

  <script src="/card.js"></script>
  <script src="/keys-view.js"></script>
  <script src="/editor.js"></script>
  <script src="/app.js"></script>
</body>
</html>
`;
