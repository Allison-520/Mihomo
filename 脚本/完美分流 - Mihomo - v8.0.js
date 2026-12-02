// ================================================================
// FlClash / Mihomo Ultimate Overwrite Script (v8.0 - Final)
// 适用平台：Windows / Android / macOS / Linux (FlClash / Mihomo 内核)
// 核心特性：双端进程直连 + 零死锁防泄露DNS + 单一数据源地区/中转归类
//           + 静态/动态错峰避高倍率兜底 + 中外双引擎MRS去广告(含白名单与自定义规则钩子) + BT/PT 客户端预防性直连
// ================================================================

// ---------------- 可调参数（集中放在顶部） ----------------
const CDN_HOST = "gcore.jsdelivr.net";                         // 统一 CDN 镜像域名；若拉取超时可换 fastly.jsdelivr.net / testingcf.jsdelivr.net / cdn.jsdelivr.net
const CUSTOM_ICON_REPO = "Allison-520/Mihomo-Traffic-routing"; // 自建图标库填 "用户名/仓库名"（留空用默认公共图标）
const CUSTOM_ICON_REF = "main";                                // 自建图标库分支名或 40 位 Commit Hash
const CUSTOM_ICON_DIR = "icons";                               // 图标在仓库内的子目录名（放在 icons 文件夹填 "icons"；放在根目录填 ""）
const ENABLE_CN_AD_RULE = true;                                // true：在原有海外广告库基础上叠加 AWAvenue 秋风中文广告规则（.mrs 二进制，低内存）
const AD_WHITELIST = [                                         // 广告误杀直连放行白名单（仅走 DIRECT；需放行到代理请用 CUSTOM_RULES；排在 AdsCN/Ads 之前；填域名后缀即可，如 "example.com"）
  // "example.com"
];
const CUSTOM_RULES = [                                         // 自定义规则（排在广告过滤之前，可用于“广告误杀放行到代理”，AD_WHITELIST 只能放行到 DIRECT）；格式同 Clash 规则，规则类型大小写均可（会统一转为大写），目标须为已存在的策略组/节点/DIRECT/REJECT；类型/目标/规则集无效的条目会被跳过并告警，IP-CIDR 与端口类规则会做基本载荷格式校验，其余类型的载荷写法不校验，写错仍可能导致加载失败
  // "DOMAIN-SUFFIX,example.com,Google",
  // "DOMAIN-SUFFIX,example.org,DIRECT"
];
const ENABLE_BT_DIRECT = true;                                 // true：BT/PT 下载客户端进程强制直连（避免耗尽机场流量/违反机场条款；代价是对等端可见真实 IP）；仅匹配这些进程，不使用 BT/PT 时对其他流量无影响
const MIXED_PORT = null;                                       // null：保留原配置/客户端端口（缺失时默认 7890）；填数字则强制覆写
const ALLOW_LAN = null;                                        // null：保留原配置/客户端设置（缺失时默认 false）；填 true/false 强制覆写
const IPV6 = false;                                            // 全局与 DNS IPv6 开关；若本地网络与机场均需 IPv6 可改为 true
const DNS_LISTEN = "127.0.0.1:1053";                           // DNS 监听地址；如需局域网共享 DNS 可改为 "0.0.0.0:1053"
const LOG_LEVEL = "error";                                     // 排错时可临时改为 "warning" 或 "info"
const MANAGE_TUN = false;                                      // false：TUN 完全交给 FlClash 界面管理（推荐）；true：由脚本写入 tun 参数
const STRICT_ROUTE = false;                                    // 仅 MANAGE_TUN = true 时生效；Windows 若严格防 DNS 泄露可改为 true
const BLOCK_QUIC = false;                                      // 默认关闭；若机场不支持 UDP 导致视频卡顿，改为 true（仅拦截海外流媒体/AI QUIC，不伤国内）
const FIND_PROCESS_MODE = "always";                            // 进程直连依赖此项；安卓若改用 FlClash“访问控制”分应用代理，可改为 "off" 更省电
const FILTER_INFO_NODES = true;                                // true：清理机场官网/续费/流量/假地址占位节点；若怀疑误删奇葩命名节点，改为 false 一键放行
const EXCLUDE_HIGH_MULT_IN_PROVIDER_AUTO = true;               // 代理集合模式下，优先测速 <=1x 节点，若该地区全为高倍率则自动降级兜底到全量测速
const PREWARM_PROVIDER_FALLBACK = false;                       // false（默认省电）：代理集合双层组按需测速(lazy:true)；true：重载即预探测，消除全高倍首包 REJECT
const BLOCK_EMPTY_REGION = true;                               // 代理集合模式下，空地区组使用原生 empty-fallback: REJECT 阻断，防止静默回落直连泄露真实 IP
const ICON_REPO_REF = "main";                                  // 默认公共图标仓库分支或 Commit Hash

function main(config) {
  if (!config || typeof config !== "object") {
    return config;
  }

  // 前置空订阅检查：在修改任何配置前直接原样返回，避免留下半残配置
  const rawProxies = Array.isArray(config["proxies"]) ? config["proxies"] : [];
  const providerNames =
    config["proxy-providers"] && typeof config["proxy-providers"] === "object"
      ? Object.keys(config["proxy-providers"])
      : [];
  const hasProviders = providerNames.length > 0;

  if (rawProxies.length === 0 && !hasProviders) {
    return config;
  }

  let rollbackConfig = config;
  try {
    rollbackConfig = JSON.parse(JSON.stringify(config));
  } catch (_) {
    rollbackConfig = config;
  }

  try {
    const uniq = arr => [...new Set(arr)];

    // ================================================================
    // 1. 基础参数与内核优化（尊重原有端口与局域网设置，移除冗余 geox-url）
    // ================================================================

    if (typeof MIXED_PORT === "number") {
      config["mixed-port"] = MIXED_PORT;
    } else if (config["mixed-port"] == null && config["port"] == null) {
      config["mixed-port"] = 7890;
    }

    if (typeof ALLOW_LAN === "boolean") {
      config["allow-lan"] = ALLOW_LAN;
    } else if (typeof config["allow-lan"] !== "boolean") {
      config["allow-lan"] = false;
    }

    if (config["allow-lan"] === false) {
      delete config["bind-address"];
    }

    config["mode"] = "rule";
    config["unified-delay"] = true;
    config["tcp-concurrent"] = true;
    config["log-level"] = LOG_LEVEL;
    config["ipv6"] = IPV6;
    config["find-process-mode"] = FIND_PROCESS_MODE;
    config["keep-alive-interval"] = 30;
    config["keep-alive-idle"] = 30;
    config["disable-keep-alive"] = false;

    config["profile"] = {
      "store-selected": true,
      "store-fake-ip": true
    };

    // 已全面迁移至 .mrs 二进制规则，关闭 GEO 自动更新并采用低内存加载模式
    config["geodata-loader"] = "memconservative";
    config["geo-auto-update"] = false;

    // ================================================================
    // 2. DNS（纯 rule-set 复用 + #DIRECT 防冷启动死锁 + 可配监听地址）
    // ================================================================

    const domesticDoH = [
      "https://dns.alidns.com/dns-query",
      "https://doh.pub/dns-query"
    ];
    const domesticDoHDirect = domesticDoH.map(url => `${url}#DIRECT`);

    const fakeIpFilter = uniq([
      "*.lan", "*.local", "*.localhost", "*.home.arpa",
      "*.in-addr.arpa", "*.ip6.arpa",
      "time.*.com", "time.*.gov", "pool.ntp.org",

      "+.push.apple.com", "mesu.apple.com",
      "swscan.apple.com", "captive.apple.com",

      "connectivitycheck.gstatic.com",
      "connectivitycheck.android.com",
      "+.msftconnecttest.com", "+.msftncsi.com",

      "localhost.ptlogin2.qq.com",
      "localhost.sec.qq.com",
      "localhost.work.weixin.qq.com",

      "+.oray.com", "+.oray.net", "+.sunlogin.net",
      "+.todesk.com", "+.todesk.net",
      "+.anydesk.com", "+.teamviewer.com",
      "+.rustdesk.com",

      "+.qq.com", "+.tencent.com", "+.wechat.com",

      "+.bilibili.com", "+.bilivideo.com", "+.hdslb.com",
      "+.taobao.com", "+.tmall.com",
      "+.aliyun.com", "+.alipay.com",
      "+.jd.com", "+.baidu.com",
      "+.163.com", "+.126.net",

      // 坚果云 WebDAV
      "+.jianguoyun.com",
      "+.nutstore.net"
    ]);

    const nameserverPolicy = {
      "rule-set:CN": domesticDoHDirect,
      "rule-set:Private": domesticDoHDirect,
      "+.jsdelivr.net": domesticDoHDirect,
      "+.jianguoyun.com": domesticDoHDirect,
      "+.nutstore.net": domesticDoHDirect,
      "+.oray.com": domesticDoHDirect,
      "+.oray.net": domesticDoHDirect,
      "+.sunlogin.net": domesticDoHDirect,
      "+.todesk.com": domesticDoHDirect,
      "+.todesk.net": domesticDoHDirect
    };

    if (CDN_HOST && !CDN_HOST.endsWith(".jsdelivr.net") && CDN_HOST !== "jsdelivr.net") {
      nameserverPolicy[CDN_HOST] = domesticDoHDirect;
    }

    config["dns"] = {
      "enable": true,
      "listen": DNS_LISTEN,
      "prefer-h3": false,
      "ipv6": IPV6,
      "respect-rules": true,
      "enhanced-mode": "fake-ip",
      "fake-ip-range": "198.18.0.1/16",
      "fake-ip-filter-mode": "blacklist",
      "fake-ip-filter": fakeIpFilter,

      "default-nameserver": [
        "223.5.5.5",
        "119.29.29.29"
      ],

      "proxy-server-nameserver": domesticDoH,
      "direct-nameserver": domesticDoH,

      "nameserver": [
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/dns-query"
      ],

      "nameserver-policy": nameserverPolicy
    };

    // IPv6 开启时补充 fake-ip 的 IPv6 地址池，否则 fake-ip 模式下 AAAA 查询无法解析（IPV6=false 时不写入，行为不变）
    if (IPV6) {
      config["dns"]["fake-ip-range6"] = "fdfe:dcba:9876::/64";
    }

    // ================================================================
    // 3. TUN / Sniffer / NTP
    // ================================================================

    if (MANAGE_TUN) {
      const existingTun =
        config["tun"] && typeof config["tun"] === "object" ? config["tun"] : {};
      config["tun"] = Object.assign({}, existingTun, {
        "enable": existingTun.enable !== false,
        "stack": "mixed",
        "dns-hijack": ["any:53", "tcp://any:53"],
        "auto-route": true,
        "auto-detect-interface": true,
        "strict-route": STRICT_ROUTE,
        "mtu": 1500,
        "disable-icmp-forwarding": true
      });
    }

    config["sniffer"] = {
      "enable": true,
      "parse-pure-ip": true,
      "force-dns-mapping": true,
      "override-destination": false,

      "sniff": {
        "HTTP": { "ports": [80, "8080-8880"] },
        "TLS": { "ports": [443, 8443] },
        "QUIC": { "ports": [443, 8443] }
      },

      "skip-domain": uniq([
        "+.push.apple.com",
        "+.mijia.cloud",
        "+.qq.com",
        "+.oray.com",
        "+.oray.net",
        "+.sunlogin.net",
        "+.todesk.com",
        "+.todesk.net",
        "+.anydesk.com",
        "+.jianguoyun.com",
        "+.nutstore.net"
      ])
    };

    // Mihomo NTP interval 单位固定为整数分钟（30 = 每 30 分钟校时一次）
    config["ntp"] = {
      "enable": true,
      "write-to-system": false,
      "server": "time.apple.com",
      "port": 123,
      "interval": 30
    };

    // ================================================================
    // 4. 地区单一数据源定义（统一派生静态识别、动态过滤与中转改名正则）
    //    注意：美国排在加拿大前，确保 US-CA 优先匹配为美国
    // ================================================================

    const ZWS = "\u200B";
    const REGION_DEFS = [
      {
        name: "香港",
        flag: "🇭🇰",
        display: `香${ZWS}港`,
        fullTokens: ["香港", "Hong\\s*Kong", "HKG"],
        shortCodes: ["HK"]
      },
      {
        name: "台湾",
        flag: "🇹🇼",
        display: `台${ZWS}湾`,
        fullTokens: ["台湾", "台灣", "台北", "新北", "高雄", "彰化", "Taiwan", "Taipei"],
        shortCodes: ["TW", "TPE", "KHH", "TSA"]
      },
      {
        name: "日本",
        flag: "🇯🇵",
        display: `日${ZWS}本`,
        fullTokens: ["日本", "东京", "東京", "大阪", "埼玉", "名古屋", "Japan", "Tokyo", "Osaka"],
        shortCodes: ["JP", "NRT", "HND", "KIX"]
      },
      {
        name: "新加坡",
        flag: "🇸🇬",
        display: `新${ZWS}加坡`,
        fullTokens: ["新加坡", "狮城", "獅城", "坡县", "Singapore"],
        shortCodes: ["SG", "SIN"]
      },
      {
        name: "韩国",
        flag: "🇰🇷",
        display: `韩${ZWS}国`,
        fullTokens: ["韩国", "韓國", "首尔", "首爾", "春川", "Korea", "Seoul"],
        shortCodes: ["KR", "ICN", "SEL"]
      },
      {
        name: "美国",
        flag: "🇺🇸",
        display: `美${ZWS}国`,
        fullTokens: [
          "美国", "美國", "美西", "美东", "洛杉矶", "圣何塞", "聖何塞", "硅谷",
          "西雅图", "纽约", "芝加哥", "达拉斯", "凤凰城", "俄勒冈",
          "United\\s*States", "America", "Los\\s*Angeles", "San\\s*Jose",
          "San\\s*Francisco", "Seattle", "New\\s*York", "Dallas", "Chicago", "Silicon"
        ],
        shortCodes: ["US[-_ ]?CA", "USA", "US", "LAX", "SFO", "JFK", "SJC", "SEA", "ORD", "DFW", "IAD"]
      },
      {
        name: "加拿大",
        flag: "🇨🇦",
        display: `加${ZWS}拿大`,
        fullTokens: ["加拿大", "多伦多", "温哥华", "蒙特利尔", "Canada", "Toronto", "Vancouver", "Montreal"],
        shortCodes: ["CA", "YYZ", "YVR"]
      },
      {
        name: "英国",
        flag: "🇬🇧",
        display: `英${ZWS}国`,
        fullTokens: ["英国", "英國", "伦敦", "倫敦", "曼彻斯特", "United\\s*Kingdom", "Britain", "London"],
        shortCodes: ["UK", "LHR", "LON"]
      }
    ];

    const namedRegions = REGION_DEFS.map(d => d.name);
    const regionOrder = namedRegions.concat(["其他地区"]);

    const regionCorePatterns = {};
    REGION_DEFS.forEach(def => {
      const fullPart = [def.flag].concat(def.fullTokens).join("|");
      const shortPart = def.shortCodes.join("|");
      regionCorePatterns[def.name] =
        `${fullPart}|(?:^|[^a-zA-Z0-9])(?:${shortPart})(?:\\d|[^a-zA-Z]|$)`;
    });

    const arrowSuffixRe2 =
      "\\s*(?:中转|中轉|入口|转发|轉發|专线|專線|直连)?\\s*(?:->|-->|=>|→|➜|➔)";

    // 为 proxy-providers 注入中转入口预处理规则（override.proxy-name，100% Go RE2 兼容）：
    // 1) 箭头中转（香港→德国 / HK->JP）统一规范并插入零宽空格，视觉美观且避开入口误匹配
    // 2) “经由/通过/经 + 地区”无箭头中转（长词优先）
    // 3) “入口地区 + 中转/入口/转发 + 另外7大区”（非贪婪 .*? 防止过度吞词，不误伤 香港中转01 / US-CA）
    const providerTransitRewriteRules = [];
    REGION_DEFS.forEach(def => {
      const allTokens = def.fullTokens.concat(def.shortCodes).join("|");
      const fullPart = def.fullTokens.join("|");
      const shortPart = def.shortCodes.join("|");

      providerTransitRewriteRules.push({
        "pattern": `(?i)(^|[^a-zA-Z0-9])(?:(?:${def.flag}\\s*)?(?:${allTokens})|${def.flag})${arrowSuffixRe2}`,
        "target": "${1}" + def.display + "→"
      });

      providerTransitRewriteRules.push({
        "pattern": `(?i)(经由|通过|经)(\\s*)(?:(?:${def.flag}\\s*)?(?:${fullPart})|${def.flag})`,
        "target": "${1}${2}" + def.display
      });

      providerTransitRewriteRules.push({
        "pattern": `(?i)(经由|通过|经)(\\s*)(?:${def.flag}\\s*)?(?:${shortPart})(\\d|[^a-zA-Z]|$)`,
        "target": "${1}${2}" + def.display + "${3}"
      });

      const others = REGION_DEFS.filter(d => d.name !== def.name);
      const otherFullAndFlags = others
        .flatMap(d => [d.flag].concat(d.fullTokens))
        .join("|");
      const otherShortCodes = others
        .flatMap(d =>
          def.name === "美国" && d.name === "加拿大"
            ? d.shortCodes.filter(c => c !== "CA")
            : d.shortCodes
        )
        .join("|");
      const otherTargetRe2 =
        `(?:${otherFullAndFlags}|(?:${otherShortCodes})(?:\\d|[^a-zA-Z]|$)|.*?(?:${otherFullAndFlags}|[^a-zA-Z0-9](?:${otherShortCodes})(?:\\d|[^a-zA-Z]|$)))`;

      providerTransitRewriteRules.push({
        "pattern": `(?i)(^|[^a-zA-Z0-9])(?:(?:${def.flag}\\s*)?(?:${allTokens})|${def.flag})(\\s*(?:中转|中轉|入口|转发|轉發)[\\s\\-_:|/]*)(${otherTargetRe2})`,
        "target": "${1}" + def.display + "${2}${3}"
      });
    });

    // ================================================================
    // 5. 节点收集、去除官网推广节点、保留名清洗与 Provider 预处理注入
    // ================================================================

    const managedGroupSet = new Set([
      "一键代理", "国内直连", "AI", "YouTube", "Google", "GitHub",
      "网络检测", "Netflix", "Spotify", "Steam", "Telegram",
      "TikTok", "Apple", "Microsoft", "广告过滤"
    ]);

    regionOrder.forEach(region => {
      managedGroupSet.add(region);
      managedGroupSet.add(`${region}-自动选择`);
      managedGroupSet.add(`${region}-低倍自动`);
      managedGroupSet.add(`${region}-全量自动`);
    });

    const reservedProxyNames = new Set([
      "DIRECT", "REJECT", "REJECT-DROP", "PASS", "GLOBAL", "COMPATIBLE"
    ]);

    const isReservedOrManagedName = name =>
      managedGroupSet.has(name) || reservedProxyNames.has(name.toUpperCase());

    if (hasProviders) {
      providerNames.forEach(name => {
        const provider = config["proxy-providers"][name];
        if (!provider || typeof provider !== "object") return;

        // 1) 自动补全健康检查，确保 url-test / fallback 对代理集合节点生效
        const hc =
          provider["health-check"] && typeof provider["health-check"] === "object"
            ? provider["health-check"]
            : {};

        if (hc.enable !== true) {
          provider["health-check"] = Object.assign({}, hc, {
            "enable": true,
            "url": hc.url || "https://www.gstatic.com/generate_204",
            "interval": hc.interval || 300,
            "timeout": hc.timeout || 5000,
            "lazy": hc.lazy !== undefined ? hc.lazy : true
          });
        }

        // 2) 注入原生 override.proxy-name 中转前缀预处理（保留订阅原有改名规则）
        const existingOverride =
          provider["override"] && typeof provider["override"] === "object"
            ? provider["override"]
            : {};
        const existingProxyNameRules = Array.isArray(existingOverride["proxy-name"])
          ? existingOverride["proxy-name"]
          : [];

        provider["override"] = Object.assign({}, existingOverride, {
          "proxy-name": existingProxyNameRules.concat(providerTransitRewriteRules)
        });
      });
    }

    // 清除官网/续费/推广/流量公告等非正常线路节点，保持面板整洁且不污染自动测速
    const infoRe2Core = [
      "官网", "官方网", "网址", "域名\\s*[:：]", "地址发布", "发布页", "永久地址", "防失联", "失联",
      "剩余流量", "流量剩余", "已用流量", "可用流量", "流量重置", "距离下次重置", "重置时间",
      "套餐到期", "购买套餐", "续费", "到期时间", "过期时间", "过期", "到期",
      "系统维护", "节点维护", "维护通知", "最新公告", "重要通知", "公告",
      "官方群组", "电报群", "通知频道", "联系客服", "联系方式", "客服", "邀请返利",
      "使用说明", "使用教程", "安装.*软件", "最新版(?:软件|客户端|本)",
      "更新.*订阅", "订阅.*更新", "下载.*客户端", "客户端(?:下载|升级|更新)", "升级.*客户端",
      "↑↑", "↓↓", "打开.*(?:上面|下面|上方|下方)", "尽快.*(?:访问|打开|更新)",
      "https?://", "(?:^|[^a-zA-Z0-9])www\\.",
      "Traffic\\s*[:：]", "Traffic\\s*Left", "Expire\\s*[:：]", "Expire\\s*Date",
      "Reset\\s*[:：]", "Reset\\s*Date", "Data\\s*Reset", "Official\\s*Website"
    ].join("|");

    const buildRe2 = parts => "(?i)(" + parts.map(p => `(?:${p})`).join("|") + ")";

    const infoNodePattern = new RegExp(infoRe2Core, "i");
    const dummyServerPattern = /^(127\.0\.0\.1|0\.0\.0\.0|localhost|example\.com)$/i;

    function isUsableProxy(proxy) {
      if (!proxy || typeof proxy !== "object" || !proxy.name) return false;
      const name = String(proxy.name).trim();
      if (!name) return false;
      if (!FILTER_INFO_NODES) return true;
      if (infoNodePattern.test(name)) return false;
      if (proxy.server && dummyServerPattern.test(String(proxy.server).trim())) return false;
      return true;
    }

    let filteredProxies = rawProxies.filter(isUsableProxy);
    if (filteredProxies.length === 0 && rawProxies.length > 0 && !hasProviders) {
      filteredProxies = rawProxies.filter(p => p && typeof p === "object" && p.name);
    }

    const seenProxyNames = new Set();
    const validProxyNames = [];
    const cleanProxies = [];
    const renameMap = {};

    filteredProxies.forEach(proxy => {
      if (proxy.udp === undefined) proxy.udp = true;

      const originalName = String(proxy.name);
      let safeName = originalName.trim();

      if (isReservedOrManagedName(safeName)) {
        safeName = safeName + " 节点";
      }
      let idx = 2;
      const baseName = safeName;
      while (seenProxyNames.has(safeName) || isReservedOrManagedName(safeName)) {
        safeName = `${baseName} (${idx++})`;
      }

      if (safeName !== originalName) renameMap[originalName] = safeName;

      proxy.name = safeName;
      seenProxyNames.add(safeName);
      validProxyNames.push(safeName);
      cleanProxies.push(proxy);
    });

    cleanProxies.forEach(proxy => {
      const dp = proxy["dialer-proxy"];
      if (dp && renameMap[dp]) proxy["dialer-proxy"] = renameMap[dp];
    });

    if (rawProxies.length > 0) {
      config["proxies"] = cleanProxies;
    }

    // ================================================================
    // 6. 图标系统（支持一键切换至个人 GitHub 自建图标仓库，自动清洗路径格式）
    // ================================================================

    const cleanCustomRepo = String(CUSTOM_ICON_REPO || "")
      .trim()
      .replace(/^https?:\/\/github\.com\//i, "")
      .replace(/\.git$/i, "")
      .replace(/^\/+|\/+$/g, "");
    const cleanCustomRef = String(CUSTOM_ICON_REF || "main").trim() || "main";
    const cleanCustomDir = String(CUSTOM_ICON_DIR || "").trim().replace(/^\/+|\/+$/g, "");

    const customIconBaseURL = cleanCustomRepo
      ? `https://${CDN_HOST}/gh/${cleanCustomRepo}@${cleanCustomRef}/${cleanCustomDir ? cleanCustomDir + "/" : ""}`
      : "";

    const iconBaseURL =
      customIconBaseURL ||
      `https://${CDN_HOST}/gh/n0de-sudo/Perfect-Rules@${ICON_REPO_REF}/Clash/icons/`;
    const vergeBase =
      customIconBaseURL ||
      `https://${CDN_HOST}/gh/clash-verge-rev/clash-verge-rev.github.io@main/docs/assets/icons/`;
    const qureBase =
      customIconBaseURL ||
      `https://${CDN_HOST}/gh/Koolson/Qure@master/IconSet/Color/`;

    const customIconMap = {
      "一键代理": vergeBase + "link.svg",
      "Google": vergeBase + "google.svg",
      "节点选择": vergeBase + "adjust.svg",
      "网络检测": qureBase + "Speedtest.png",
      "加拿大": qureBase + "Canada.png",
      "英国": qureBase + "United_Kingdom.png",
      "其他地区": qureBase + "United_Nations.png"
    };

    const flclashMap = {
      "国内直连": "China.png",
      "AI": "AI.png",
      "YouTube": "YouTube.png",
      "GitHub": "GitHub.png",
      "Netflix": "Netflix.png",
      "Spotify": "Spotify.png",
      "Steam": "Steam.png",
      "Telegram": "Telegram.png",
      "TikTok": "TikTok.png",
      "Apple": "Apple.png",
      "Microsoft": "Microsoft.png",
      "香港": "Hong_Kong.png",
      "台湾": "Taiwan.png",
      "日本": "Japan.png",
      "新加坡": "Singapore.png",
      "韩国": "Korea.png",
      "美国": "United_States.png"
    };

    const svgMap = {
      "自动选择": vergeBase + "speed.svg",
      "故障转移": vergeBase + "ambulance.svg",
      "广告过滤": vergeBase + "bug.svg",
      "全局直连": vergeBase + "link.svg"
    };

    const fallbackSvgPool = [
      "adjust.svg", "speed.svg", "ambulance.svg",
      "bug.svg", "fish.svg", "block.svg"
    ].map(f => vergeBase + f);

    const usedIconUrls = new Set();

    function getUniqueIconUrl(group) {
      const name = group.name;

      if (
        group.hidden &&
        (name.endsWith("-自动选择") || name.endsWith("-低倍自动") || name.endsWith("-全量自动"))
      ) {
        return svgMap["自动选择"];
      }

      let url = null;
      if (customIconMap[name]) {
        url = customIconMap[name];
      } else if (flclashMap[name]) {
        url = iconBaseURL + flclashMap[name];
      } else if (svgMap[name]) {
        url = svgMap[name];
      }

      if (url && !usedIconUrls.has(url)) {
        usedIconUrls.add(url);
        return url;
      }

      for (const candidate of fallbackSvgPool) {
        if (!usedIconUrls.has(candidate)) {
          usedIconUrls.add(candidate);
          return candidate;
        }
      }

      return fallbackSvgPool[0];
    }

    // ================================================================
    // 7. 区域组（统一词表派生 + 静动态中转全对齐 + 严密倍率正则 + 错峰兜底）
    // ================================================================

    // 美国 + CA（加州）不应同时落入加拿大组：覆盖 US-CA / 美国CA01 / 美西-CA / 🇺🇸 CA / United States CA 及加州城市名
    const usCaliforniaExcludeRe2 =
      "(?:^|[^a-zA-Z0-9])(?:US|USA)[-_ ]?CA(?:\\d|[^a-zA-Z]|$)" +
      "|(?:🇺🇸|美国|美國|美西|美东)(?:[^\\n]*?[^a-zA-Z0-9])?CA(?:\\d|[^a-zA-Z]|$)" +
      "|United\\s*States[^\\n]*?[^a-zA-Z0-9]CA(?:\\d|[^a-zA-Z]|$)" +
      "|Los\\s*Angeles|San\\s*Jose|San\\s*Francisco|Silicon|洛杉矶|圣何塞|聖何塞|硅谷";

    // 倍率 > 1 的数值（支持 1.10x / x1.50 / 2x / 10倍 / 倍率: 2 等，同时保护 0.5x 与 1.0x）
    const highNumRe2 = "(?:(?:[2-9]\\d*|1\\d+)(?:\\.\\d+)?|1\\.\\d*[1-9]\\d*)";
    const highMultRe2 =
      `(?:^|[^a-zA-Z0-9.])(?:(?:[x×]|倍率\\s*[:：]?)\\s*${highNumRe2}|${highNumRe2}\\s*(?:[x×]|倍))(?:[^a-zA-Z0-9]|$)`;

    const allFlags = REGION_DEFS.map(d => d.flag).join("|");
    const allFullTokens = REGION_DEFS.flatMap(d => d.fullTokens).join("|");
    const allShortCodes = REGION_DEFS.flatMap(d => d.shortCodes).join("|");
    const unifiedTransitHead =
      `(?:(?:(?:${allFlags})\\s*)?(?:${allFullTokens}|${allShortCodes})|${allFlags})`;

    const arrowAnyPattern = /(?:->|-->|=>|→|➜|➔)/;
    const destinationTokenPattern = /[a-zA-Z\u4e00-\u9fff]|[\uD83C][\uDDE6-\uDDFF]/;
    const viaNonDestNoisePattern =
      /(?:到|至|往|去|的|中转|中轉|入口|转发|轉發|专线|專線|直连|直連|节点|節點|线路|線路|优化|優化|高速|原生|家宽|家寬|解锁|解鎖|流媒体|流媒體|倍率\s*[:：]?\s*\d+(?:\.\d+)?)|(?:^|[^a-zA-Z0-9.])(?:[xX×]\s*\d+(?:\.\d+)?|\d+(?:\.\d+)?\s*(?:[xX×]|倍))(?=[^a-zA-Z0-9]|$)|(?:^|[^a-zA-Z])(?:IPLC|IEPL|BGP|CN2|GIA|AnyTLS|VLESS|VMess|Trojan|SSR?|HY2|Hysteria2?)(?=[^a-zA-Z]|$)/gi;

    const transitArrowPattern = new RegExp(
      `(^|[^a-zA-Z0-9])${unifiedTransitHead}${arrowSuffixRe2}`,
      "gi"
    );
    const transitWordPattern = new RegExp(
      `(^|[^a-zA-Z0-9])${unifiedTransitHead}\\s*(?:中转|中轉|入口|转发|轉發)`,
      "gi"
    );
    const viaRegionPattern = new RegExp(
      `(?:经由|通过|经)\\s*(?:(?:${allFlags})\\s*)?(?:${allFullTokens}|(?:${allShortCodes})(?=\\d|[^a-zA-Z]|$)|${allFlags})`,
      "gi"
    );
    const usMarkerPattern = new RegExp(regionCorePatterns["美国"], "i");

    // 歧义词防护（仅静态识别）：America 默认视为美国，但名字含“南美/拉美/中美洲/South|Latin|Central America”时不算；
    // SEA 默认视为西雅图，但名字含“东南亚/Southeast Asia”时不算。
    // 注意：provider 模式的 filter 正则无法表达“有条件才算”，America / SEA 一律按美国处理（误判率低，已接受）。
    const southAmericaHintRe = /南美|拉美|拉丁美洲|中美洲|(?:South|Latin|Central)\s*America/i;
    const southeastAsiaHintRe = /东南亚|(?:South\s*East|Southeast)\s*Asia/i;
    const americaTokenRe = /America/gi;
    const seaTokenRe = /(^|[^a-zA-Z0-9])SEA(?=\d|[^a-zA-Z]|$)/gi;

    function neutralizeAmbiguousUSTokens(text) {
      let t = String(text);
      if (southAmericaHintRe.test(t)) t = t.replace(americaTokenRe, " ");
      if (southeastAsiaHintRe.test(t)) t = t.replace(seaTokenRe, "$1 ");
      return t;
    }

    function findLastRegionMatch(text) {
      let bestRegion = null;
      let bestIndex = -1;

      for (let i = 0; i < namedRegions.length; i++) {
        const region = namedRegions[i];
        const regex = new RegExp(regionCorePatterns[region], "gi");
        let match;
        while ((match = regex.exec(text)) !== null) {
          if (match.index > bestIndex) {
            bestIndex = match.index;
            bestRegion = region;
          }
          if (match[0].length === 0) regex.lastIndex++;
        }
      }

      return bestRegion;
    }

    function detectRegion(proxyName) {
      const original = neutralizeAmbiguousUSTokens(proxyName);
      transitArrowPattern.lastIndex = 0;
      const hadTransitArrow = transitArrowPattern.test(original);
      transitArrowPattern.lastIndex = 0;

      // 明确箭头中转（如“香港→德国 01”“香港→日本 01”）：严格按最后一个箭头右侧落地归类
      if (hadTransitArrow) {
        const arrowParts = original.split(arrowAnyPattern);
        let afterArrow = arrowParts[arrowParts.length - 1] || "";

        if (usMarkerPattern.test(afterArrow)) {
          afterArrow = afterArrow.replace(/(^|[^a-zA-Z0-9])CA(?=\d|[^a-zA-Z]|$)/gi, "$1");
        }

        const fromExit = findLastRegionMatch(afterArrow);
        if (fromExit) return fromExit;

        if (destinationTokenPattern.test(afterArrow)) {
          return "其他地区";
        }
      }

      viaRegionPattern.lastIndex = 0;
      const hadViaTransit = viaRegionPattern.test(original);
      viaRegionPattern.lastIndex = 0;

      let normalized = original
        .replace(transitArrowPattern, "$1 ")
        .replace(transitWordPattern, "$1 ")
        .replace(viaRegionPattern, " ");

      if (usMarkerPattern.test(normalized)) {
        normalized = normalized.replace(/(^|[^a-zA-Z0-9])CA(?=\d|[^a-zA-Z]|$)/gi, "$1");
      }

      const fromStripped = findLastRegionMatch(normalized);
      if (fromStripped) return fromStripped;

      // 明确“经由/通过/经”中转且剥离后仍含冷门落地名（如“经香港到德国”），直接归入其他地区
      if (hadViaTransit) {
        const strippedDest = normalized.replace(viaNonDestNoisePattern, " ");
        if (destinationTokenPattern.test(strippedDest)) {
          return "其他地区";
        }
      }

      const fromOriginal = findLastRegionMatch(original);
      return fromOriginal || "其他地区";
    }

    function getMultiplierWeight(name) {
      const str = String(name);
      const prefixMatch = str.match(/(?:^|[^a-zA-Z0-9.])[xX×]\s*(\d+(?:\.\d+)?)(?:[^a-zA-Z0-9]|$)/);
      if (prefixMatch) return parseFloat(prefixMatch[1]);
      const suffixMatch = str.match(/(?:^|[^a-zA-Z0-9.])(\d+(?:\.\d+)?)\s*(?:[xX×]|倍)(?:[^a-zA-Z0-9]|$)/);
      if (suffixMatch) return parseFloat(suffixMatch[1]);
      const labelMatch = str.match(/倍率\s*[:：]?\s*(\d+(?:\.\d+)?)/);
      if (labelMatch) return parseFloat(labelMatch[1]);
      return 1;
    }

    const regionNodes = {};
    regionOrder.forEach(r => { regionNodes[r] = []; });

    validProxyNames.forEach(name => {
      regionNodes[detectRegion(name)].push(name);
    });

    const regionGroups = [];
    const regionAutoGroups = [];

    regionOrder.forEach(region => {
      const uniqueNodes = uniq(regionNodes[region]).sort(
        (a, b) => getMultiplierWeight(a) - getMultiplierWeight(b)
      );

      if (uniqueNodes.length === 0 && !hasProviders) return;

      const autoGroupName = `${region}-自动选择`;
      const lowMultNodes = uniqueNodes.filter(n => getMultiplierWeight(n) <= 1);

      const selectGroup = {
        "name": region,
        "type": "select",
        "proxies": [autoGroupName].concat(uniqueNodes)
      };

      if (!hasProviders) {
        // 纯静态订阅：优先测速 <= 1x；若全为高倍率则自动兜底纳入全部节点
        const autoStaticNodes = lowMultNodes.length > 0 ? lowMultNodes : uniqueNodes;

        regionAutoGroups.push({
          "name": autoGroupName,
          "type": "url-test",
          "proxies": autoStaticNodes,
          "url": "https://www.gstatic.com/generate_204",
          "interval": 300,
          "timeout": 5000,
          "tolerance": 50,
          "lazy": true,
          "hidden": true
        });
      } else {
        // 动态/混合订阅配置
        selectGroup.use = providerNames.slice();
        // 说明：地区 select 组的成员里始终包含对应的自动选择组，本身不会为空，因此无需设置 empty-fallback；
        // 空地区由下方 url-test 自动组的 empty-fallback 落到 REJECT（BLOCK_EMPTY_REGION），不会回落到 DIRECT。

        const infoPart = FILTER_INFO_NODES ? [infoRe2Core] : [];
        const regionFilterRe2 =
          region === "其他地区" ? null : buildRe2([regionCorePatterns[region]]);

        let excludeParts;
        if (region === "其他地区") {
          // 中转入口已插入零宽空格，不含连续地区词，因此“香港→德国”会直接落入此组
          excludeParts = infoPart.concat(namedRegions.map(r => regionCorePatterns[r]));
        } else {
          selectGroup.filter = regionFilterRe2;
          excludeParts = infoPart.slice();
          if (region === "加拿大") excludeParts.push(usCaliforniaExcludeRe2);
        }

        if (excludeParts.length > 0) {
          selectGroup["exclude-filter"] = buildRe2(excludeParts);
        }

        if (EXCLUDE_HIGH_MULT_IN_PROVIDER_AUTO) {
          // 动态订阅错峰双层降级兜底：
          // 默认 lazy: true 避免空闲地区后台耗电；如需消除全高倍首包 REJECT，开启顶部 PREWARM_PROVIDER_FALLBACK
          const fallbackLazy = !PREWARM_PROVIDER_FALLBACK;
          const lowAutoName = `${region}-低倍自动`;
          const allAutoName = `${region}-全量自动`;

          const lowAutoGroup = {
            "name": lowAutoName,
            "type": "url-test",
            "use": providerNames.slice(),
            "url": "https://www.gstatic.com/generate_204",
            "interval": 180,
            "timeout": 5000,
            "tolerance": 50,
            "lazy": fallbackLazy,
            "hidden": true,
            "empty-fallback": "REJECT"
          };
          if (lowMultNodes.length > 0) lowAutoGroup.proxies = lowMultNodes;
          if (regionFilterRe2) lowAutoGroup.filter = regionFilterRe2;
          lowAutoGroup["exclude-filter"] = buildRe2(excludeParts.concat([highMultRe2]));

          const allAutoGroup = {
            "name": allAutoName,
            "type": "url-test",
            "use": providerNames.slice(),
            "url": "https://www.gstatic.com/generate_204",
            "interval": 300,
            "timeout": 5000,
            "tolerance": 50,
            "lazy": true,
            "hidden": true
          };
          if (uniqueNodes.length > 0) allAutoGroup.proxies = uniqueNodes;
          if (regionFilterRe2) allAutoGroup.filter = regionFilterRe2;
          if (excludeParts.length > 0) allAutoGroup["exclude-filter"] = buildRe2(excludeParts);
          if (BLOCK_EMPTY_REGION) allAutoGroup["empty-fallback"] = "REJECT";

          const fallbackAutoGroup = {
            "name": autoGroupName,
            "type": "fallback",
            "proxies": [lowAutoName, allAutoName],
            "url": "https://www.gstatic.com/generate_204",
            "interval": 600,
            "timeout": 5000,
            "lazy": fallbackLazy,
            "hidden": true
          };
          if (BLOCK_EMPTY_REGION) fallbackAutoGroup["empty-fallback"] = "REJECT";

          regionAutoGroups.push(fallbackAutoGroup, lowAutoGroup, allAutoGroup);
        } else {
          const autoGroup = {
            "name": autoGroupName,
            "type": "url-test",
            "use": providerNames.slice(),
            "url": "https://www.gstatic.com/generate_204",
            "interval": 300,
            "timeout": 5000,
            "tolerance": 50,
            "lazy": true,
            "hidden": true
          };
          if (uniqueNodes.length > 0) autoGroup.proxies = uniqueNodes;
          if (regionFilterRe2) autoGroup.filter = regionFilterRe2;
          if (excludeParts.length > 0) autoGroup["exclude-filter"] = buildRe2(excludeParts);
          if (BLOCK_EMPTY_REGION) autoGroup["empty-fallback"] = "REJECT";

          regionAutoGroups.push(autoGroup);
        }
      }

      regionGroups.push(selectGroup);
    });

    const availableRegions = regionGroups.map(g => g.name);
    const availableRegionSet = new Set(availableRegions);

    // ================================================================
    // 8. 业务组与主控组（固定统一分组架构，覆写接管原订阅代理组）
    // ================================================================

    const domesticDirectGroup = {
      "name": "国内直连",
      "type": "select",
      "proxies": ["DIRECT"]
    };

    const mainSelector = {
      "name": "一键代理",
      "type": "select",
      "proxies": availableRegions.concat(["国内直连"])
    };

    const businessPreferredRegions = {
      "AI": ["美国", "新加坡", "台湾", "日本", "英国", "加拿大", "韩国", "其他地区", "香港"],
      "TikTok": ["台湾", "新加坡", "日本", "美国", "韩国", "英国", "加拿大", "其他地区", "香港"],
      "YouTube": ["香港", "新加坡", "台湾", "日本", "美国", "韩国", "英国", "加拿大", "其他地区"],
      "Google": ["新加坡", "香港", "台湾", "日本", "美国", "韩国", "英国", "加拿大", "其他地区"]
    };

    const directFirstGroups = new Set(["Apple", "Microsoft", "Steam"]);

    function createBusinessGroup(name) {
      const preferredOrder = businessPreferredRegions[name] || regionOrder;
      const orderedRegions = preferredOrder.filter(r => availableRegionSet.has(r));

      const proxies = directFirstGroups.has(name)
        ? ["国内直连"].concat(orderedRegions)
        : orderedRegions.concat(["国内直连"]);

      return { "name": name, "type": "select", "proxies": proxies };
    }

    const businessGroupNames = [
      "AI", "YouTube", "Google", "GitHub",
      "Netflix", "Spotify", "Steam", "Telegram",
      "TikTok", "Apple", "Microsoft", "网络检测"
    ];

    const businessGroups = businessGroupNames.map(createBusinessGroup);

    const adBlockGroup = {
      "name": "广告过滤",
      "type": "select",
      "proxies": ["REJECT", "DIRECT"]
    };

    // ================================================================
    // 9. 组装所有代理组、分配图标并净化依赖树（确保全机场零报错）
    // ================================================================

    config["proxy-groups"] = [mainSelector]
      .concat(businessGroups)
      .concat([adBlockGroup])
      .concat(regionGroups)
      .concat([domesticDirectGroup])
      .concat(regionAutoGroups);

    config["proxy-groups"].forEach(group => {
      group.icon = getUniqueIconUrl(group);

      if (Array.isArray(group.proxies)) {
        group.proxies = uniq(group.proxies).filter(p => p !== group.name);
      }
    });

    const validTargets = new Set([
      "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"
    ]);

    validProxyNames.forEach(n => validTargets.add(n));
    config["proxy-groups"].forEach(g => validTargets.add(g.name));

    config["proxy-groups"].forEach(group => {
      const usesProvider = Array.isArray(group.use) && group.use.length > 0;

      if (Array.isArray(group.proxies)) {
        group.proxies = group.proxies.filter(p => validTargets.has(p));

        if (group.proxies.length === 0) {
          if (usesProvider) {
            delete group.proxies;
          } else {
            group.proxies = group.name === "广告过滤" ? ["REJECT"] : ["DIRECT"];
          }
        }
      } else if (!usesProvider) {
        group.proxies = group.name === "广告过滤" ? ["REJECT"] : ["DIRECT"];
      }
    });

    // ================================================================
    // 10. 路由规则（MetaCubeX 官方 MRS + AWAvenue 中文去广告 + 白名单 + 双端进程直连）
    // ================================================================

    const mrsBaseURL =
      `https://${CDN_HOST}/gh/MetaCubeX/meta-rules-dat@meta/geo/`;

    function createMrsProvider(subPath, behavior, localFilename) {
      return {
        "type": "http",
        "behavior": behavior,
        "format": "mrs",
        "url": mrsBaseURL + subPath,
        "path": "./ruleset/" + localFilename,
        "interval": 86400
      };
    }

    const ruleProviders = {
      "AI": createMrsProvider("geosite/category-ai-!cn.mrs", "domain", "ai.mrs"),
      "YouTube": createMrsProvider("geosite/youtube.mrs", "domain", "youtube.mrs"),
      "Google": createMrsProvider("geosite/google.mrs", "domain", "google.mrs"),
      "GoogleIP": createMrsProvider("geoip/google.mrs", "ipcidr", "google-ip.mrs"),
      "GitHub": createMrsProvider("geosite/github.mrs", "domain", "github.mrs"),
      "Netflix": createMrsProvider("geosite/netflix.mrs", "domain", "netflix.mrs"),
      "NetflixIP": createMrsProvider("geoip/netflix.mrs", "ipcidr", "netflix-ip.mrs"),
      "Spotify": createMrsProvider("geosite/spotify.mrs", "domain", "spotify.mrs"),
      "Steam": createMrsProvider("geosite/steam.mrs", "domain", "steam.mrs"),
      "Telegram": createMrsProvider("geosite/telegram.mrs", "domain", "telegram.mrs"),
      "TelegramIP": createMrsProvider("geoip/telegram.mrs", "ipcidr", "telegram-ip.mrs"),
      "TikTok": createMrsProvider("geosite/tiktok.mrs", "domain", "tiktok.mrs"),
      "Apple": createMrsProvider("geosite/apple.mrs", "domain", "apple.mrs"),
      "Microsoft": createMrsProvider("geosite/microsoft.mrs", "domain", "microsoft.mrs"),
      "NetworkTest": createMrsProvider("geosite/ookla-speedtest.mrs", "domain", "speedtest.mrs"),
      "Ads": createMrsProvider("geosite/category-ads-all.mrs", "domain", "ads.mrs"),
      "Private": createMrsProvider("geosite/private.mrs", "domain", "private.mrs"),
      "PrivateIP": createMrsProvider("geoip/private.mrs", "ipcidr", "private-ip.mrs"),
      "CN": createMrsProvider("geosite/cn.mrs", "domain", "cn.mrs"),
      "CNIP": createMrsProvider("geoip/cn.mrs", "ipcidr", "cn-ip.mrs")
    };

    if (ENABLE_CN_AD_RULE) {
      ruleProviders["AdsCN"] = {
        "type": "http",
        "behavior": "domain",
        "format": "mrs",
        "url": `https://${CDN_HOST}/gh/TG-Twilight/AWAvenue-Ads-Rule@main/Filters/AWAvenue-Ads-Rule-Clash.mrs`,
        "path": "./ruleset/ads-awavenue.mrs",
        "interval": 86400
      };
    }

    config["rule-providers"] = ruleProviders;

    const privateCidrs = [
      "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
      "100.64.0.0/10",
      "169.254.0.0/16",
      "224.0.0.0/4"
    ];

    // 核心免误伤直连域名（排在广告拦截之前，确保 WebDAV 与远程桌面绝对稳定）
    const criticalDirectDomainSuffixes = [
      "jianguoyun.com", "nutstore.net",
      "oray.com", "oray.net", "sunlogin.net",
      "todesk.com", "todesk.net", "anydesk.com",
      "teamviewer.com", "rustdesk.com",
      "parsecgaming.com", "parsec.cloud"
    ];

    // 用户自定义广告放行白名单（自动清理前后空格及多余前缀）
    const adWhitelistRules = uniq(
      (Array.isArray(AD_WHITELIST) ? AD_WHITELIST : [])
        .map(d => String(d || "").trim().replace(/^\+?\.+/, ""))
        .filter(Boolean)
    ).map(d => `DOMAIN-SUFFIX,${d},DIRECT`);

    // 放在广告过滤之后的直连域名（允许先拦截广告子域，正文依然直连）
    const postAdDirectDomainSuffixes = [
      "netease.com"
    ];

    const desktopProcesses = [
      "WeChat", "Weixin", "QQ",
      "SunloginClient", "ToDesk", "AnyDesk", "TeamViewer", "RustDesk",
      "DingTalk", "Feishu",
      "CloudMusic", "Bilibili", "BaiduNetdisk", "Thunder", "WeGame"
    ];

    const mobileAndExtraProcesses = [
      "Lark",
      "com.tencent.mm",
      "com.tencent.mobileqq",
      "com.alibaba.android.rimet",
      "com.ss.android.lark",
      "com.netease.cloudmusic",
      "tv.danmaku.bili",
      "tv.danmaku.bilibilihd",
      "com.baidu.netdisk",
      "nutstore.android",
      "youqu.android.todesk",
      "com.oray.sunlogin",
      "com.taobao.taobao",
      "com.eg.android.AlipayGphone"
    ];

    const processRules = desktopProcesses
      .flatMap(n => [`PROCESS-NAME,${n}.exe,DIRECT`, `PROCESS-NAME,${n},DIRECT`])
      .concat(mobileAndExtraProcesses.map(n => `PROCESS-NAME,${n},DIRECT`));

    // BT / PT 下载客户端进程直连（排在广告过滤之前，避免 Tracker 域名被广告库误杀；进程名大小写各生成一份以保证 Windows/Linux/macOS 都能命中）
    const btDesktopProcesses = [
      "qBittorrent", "qbittorrent-nox", "BitComet", "uTorrent", "BitTorrent",
      "Transmission", "transmission-qt", "transmission-daemon",
      "Deluge", "Vuze", "Tixati", "FrostWire", "rtorrent"
    ];
    const btMobileProcesses = [
      "org.proninyaroslav.libretorrent",
      "com.delphicoder.flud",
      "com.utorrent.client",
      "com.bittorrent.client",
      "com.frostwire.android"
    ];
    const btRules = ENABLE_BT_DIRECT
      ? uniq(btDesktopProcesses.flatMap(n => [n, n.toLowerCase()]))
          .flatMap(n => [`PROCESS-NAME,${n}.exe,DIRECT`, `PROCESS-NAME,${n},DIRECT`])
          .concat(btMobileProcesses.map(n => `PROCESS-NAME,${n},DIRECT`))
      : [];

    // 用户自定义规则校验：目标必须是已存在的策略组/节点/内置策略，且引用的 RULE-SET 必须已定义；
    // 无效条目跳过并告警，避免常见手误（规则类型 / 目标组 / 规则集名写错）导致配置加载失败；
    // 规则类型已在上方统一转为大写，此处按大写精确匹配白名单
    // 载荷基本校验：仅覆盖最常见且最容易写错的两类（CIDR 与端口），其余类型的载荷不校验
    const isValidCidr = p => {
      const m = /^([^/]+)\/(\d{1,3})$/.exec(p || "");
      if (!m) return false;
      const addr = m[1], len = Number(m[2]);
      if (addr.includes(":")) return /^[0-9a-fA-F:.]+$/.test(addr) && len <= 128;
      const o = addr.split(".");
      return o.length === 4 && o.every(x => /^\d{1,3}$/.test(x) && Number(x) <= 255) && len <= 32;
    };
    const isValidPortList = p =>
      /^\d{1,5}(-\d{1,5})?(\/\d{1,5}(-\d{1,5})?)*$/.test(p || "") &&
      String(p).split(/[\/-]/).every(x => Number(x) <= 65535);
    const customPayloadValid = (type, payload) => {
      if (type === "IP-CIDR" || type === "IP-CIDR6" || type === "SRC-IP-CIDR") return isValidCidr(payload);
      if (type === "DST-PORT" || type === "SRC-PORT" || type === "IN-PORT") return isValidPortList(payload);
      return true;
    };
    const CUSTOM_RULE_TYPES = new Set([
      "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-WILDCARD",
      "GEOSITE", "GEOIP", "IP-CIDR", "IP-CIDR6", "IP-SUFFIX", "IP-ASN",
      "SRC-GEOIP", "SRC-IP-ASN", "SRC-IP-CIDR", "SRC-IP-SUFFIX",
      "DST-PORT", "SRC-PORT", "IN-PORT", "IN-TYPE", "IN-USER", "IN-NAME",
      "PROCESS-NAME", "PROCESS-NAME-REGEX", "PROCESS-PATH", "PROCESS-PATH-REGEX",
      "UID", "NETWORK", "DSCP", "RULE-SET", "AND", "OR", "NOT"
    ]);
    const customRules = (Array.isArray(CUSTOM_RULES) ? CUSTOM_RULES : [])
      .map(r => {
        // 规则类型大小写均可：统一转为大写后再校验和输出，保证无论内核是否区分大小写都能正确解析
        const s = String(r || "").trim();
        const i = s.indexOf(",");
        return i > 0 ? s.slice(0, i).trim().toUpperCase() + s.slice(i) : s;
      })
      .filter((r, i, arr) => r && arr.indexOf(r) === i)
      .filter(rule => {
        if (!rule) return false;
        const parts = rule.split(",").map(s => s.trim());
        const last = parts[parts.length - 1];
        const hasNoResolve = /^no-resolve$/i.test(last);
        const target = hasNoResolve ? parts[parts.length - 2] : last;
        let reason = "";
        if (parts.length < (hasNoResolve ? 4 : 3) || /^MATCH$/i.test(parts[0])) {
          reason = "格式不完整或不允许使用 MATCH";
        } else if (!CUSTOM_RULE_TYPES.has(parts[0])) {
          reason = `规则类型 "${parts[0]}" 不受支持`;
        } else if (!customPayloadValid(parts[0], parts[1])) {
          reason = `载荷 "${parts[1]}" 格式无效`;
        } else if (!target || !validTargets.has(target)) {
          reason = `目标 "${target}" 不存在`;
        } else if (/^RULE-SET$/i.test(parts[0]) && !Object.prototype.hasOwnProperty.call(ruleProviders, parts[1])) {
          reason = `规则集 "${parts[1]}" 未定义`;
        }
        if (reason) {
          if (typeof console !== "undefined" && typeof console.warn === "function") {
            console.warn(`[Mihomo Override] Skipping CUSTOM_RULES (${reason}): ${rule}`);
          }
          return false;
        }
        return true;
      });

    const adBlockRules = (ENABLE_CN_AD_RULE ? ["RULE-SET,AdsCN,广告过滤"] : [])
      .concat(["RULE-SET,Ads,广告过滤"]);

    const networkTestDomainSuffixes = [
      "browserleaks.com", "ip.sb", "ipleak.net",
      "ipinfo.io", "whoer.net", "fast.com", "speed.cloudflare.com"
    ];

    const aiDomainSuffixes = [
      "gemini.google.com", "aistudio.google.com",
      "generativelanguage.googleapis.com",
      "alkalimakersuite-pa.clients6.google.com",
      "proactivebackend-pa.googleapis.com",
      "notebooklm.google.com", "labs.google", "deepmind.google",
      "chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com",
      "claude.ai", "claude.com", "anthropic.com",
      "perplexity.ai", "x.ai", "grok.com"
    ];

    const quicBlockRules = BLOCK_QUIC
      ? ["YouTube", "Google", "AI", "Netflix", "TikTok"].map(
          set => `AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,${set})),REJECT`
        )
      : [];

    config["rules"] = []
      // 1. 局域网与保留网段直连
      .concat([
        "DOMAIN-SUFFIX,lan,DIRECT",
        "DOMAIN-SUFFIX,local,DIRECT",
        "DOMAIN-SUFFIX,localhost,DIRECT"
      ])
      .concat(privateCidrs.map(c => `IP-CIDR,${c},DIRECT,no-resolve`))

      // 2. 坚果云 / 远控 / 串流核心域名优先直连 + 用户广告放行白名单
      .concat(criticalDirectDomainSuffixes.map(d => `DOMAIN-SUFFIX,${d},DIRECT`))
      .concat(adWhitelistRules)

      // 2b. 用户自定义规则（含“放行到代理”的广告误杀修正）
      .concat(customRules)

      // 2c. BT / PT 下载客户端进程直连
      .concat(btRules)

      // 3. 中外双引擎广告过滤（置于进程直连前，规则模式与国内直连均可生效）
      .concat(adBlockRules)

      // 4. 双端（Windows / Android）国产软件进程强制直连 + 网易域名直连
      .concat(processRules)
      .concat(postAdDirectDomainSuffixes.map(d => `DOMAIN-SUFFIX,${d},DIRECT`))

      // 5. 网络检测
      .concat(networkTestDomainSuffixes.map(d => `DOMAIN-SUFFIX,${d},网络检测`))
      .concat(["RULE-SET,NetworkTest,网络检测"])

      // 6. 可选精准拦截海外 QUIC
      .concat(quicBlockRules)

      // 7. AI 优先分流（置顶防止 Gemini 等被 Google 组截胡）
      .concat(aiDomainSuffixes.map(d => `DOMAIN-SUFFIX,${d},AI`))
      .concat(["RULE-SET,AI,AI"])

      // 8. YouTube 优先分流
      .concat([
        "DOMAIN-SUFFIX,youtube.com,YouTube",
        "DOMAIN-SUFFIX,youtu.be,YouTube",
        "DOMAIN-SUFFIX,googlevideo.com,YouTube",
        "DOMAIN-SUFFIX,ytimg.com,YouTube",
        "RULE-SET,YouTube,YouTube"
      ])

      // 9. Google 及其他核心服务分流
      .concat([
        "DOMAIN-SUFFIX,google.com,Google",
        "DOMAIN-SUFFIX,googleapis.cn,Google",
        "DOMAIN-SUFFIX,gstatic.com,Google",
        "DOMAIN-SUFFIX,xn--ngstr-lra8j.com,Google",
        "DOMAIN-SUFFIX,github.io,GitHub",

        "RULE-SET,Google,Google",
        "RULE-SET,GitHub,GitHub",
        "RULE-SET,Netflix,Netflix",
        "RULE-SET,Spotify,Spotify",
        "RULE-SET,Steam,Steam",
        "RULE-SET,Telegram,Telegram",
        "RULE-SET,TikTok,TikTok",
        "RULE-SET,Apple,Apple",
        "RULE-SET,Microsoft,Microsoft"
      ])

      // 10. 国内直连兜底
      .concat([
        "RULE-SET,Private,国内直连",
        "RULE-SET,PrivateIP,国内直连,no-resolve",
        "RULE-SET,CN,国内直连",
        "RULE-SET,CNIP,国内直连,no-resolve"
      ])

      // 11. 海外纯 IP 应用补充规则
      .concat([
        "RULE-SET,TelegramIP,Telegram,no-resolve",
        "RULE-SET,GoogleIP,Google,no-resolve",
        "RULE-SET,NetflixIP,Netflix,no-resolve"
      ])

      // 12. 漏网之鱼
      .concat(["MATCH,一键代理"]);

    return config;
  } catch (err) {
    if (typeof console !== "undefined" && typeof console.error === "function") {
      console.error("[Mihomo Override] Script error, rolling back config:", err);
    }
    return rollbackConfig;
  }
}