const assert = require("assert");
const crypto = require("crypto");
const lib = require("../scripts/cainiao_pickup.js");

function nodeMd5(s) {
  return crypto.createHash("md5").update(Buffer.from(s, "utf8")).digest("hex");
}

async function runTests() {
  // 1. MD5 一致性测试（含短串、跨 64 字节分块长串、中文与 Emoji）
  const samples = [
    "",
    "a",
    "abc",
    "message digest",
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_extra",
    "token123&1732600000000&12574478&{\"pageSize\":50,\"currentPage\":1,\"needTemporality\":false,\"needDynInfo\":\"{'needFindTemporality':true,'needAppointment':true}\"}",
    "菜鸟驿站·万科城店 📦 取件码 3-2-1048",
  ];
  for (const s of samples) {
    assert.strictEqual(lib.md5(s), nodeMd5(s), `MD5 mismatch on: ${s}`);
  }
  console.log("✓ MD5 (ASCII + UTF-8 + multi-block) passed");

  // 2. 存储加密隔离测试（CTR + 模拟 Loon $crypto.aes GCM）
  const secretJson = JSON.stringify({ unb: "2200123456", cookie2: "sec_ck2", _m_h5_tk: "tok_123" });
  const encCtr = lib.encryptText(secretJson, "my-pin-888");
  assert(encCtr.startsWith("ctr1:"));
  assert(!encCtr.includes("sec_ck2"));
  assert.strictEqual(lib.decryptText(encCtr, "my-pin-888"), secretJson);
  assert.strictEqual(lib.decryptText(encCtr, "wrong-pin"), "");
  assert.strictEqual(lib.decryptText(encCtr.slice(0, -2) + "ff", "my-pin-888"), "");

  global.$crypto = {
    aes: {
      encrypt(plainBytes, opts) {
        const cipher = crypto.createCipheriv("aes-256-gcm", Buffer.from(opts.key), Buffer.from(opts.iv));
        const ct = Buffer.concat([cipher.update(Buffer.from(plainBytes)), cipher.final()]);
        const tag = cipher.getAuthTag();
        return { ciphertext: new Uint8Array(ct), tag: new Uint8Array(tag) };
      },
      decrypt(cipherBytes, opts) {
        const decipher = crypto.createDecipheriv("aes-256-gcm", Buffer.from(opts.key), Buffer.from(opts.iv));
        decipher.setAuthTag(Buffer.from(opts.tag));
        const pt = Buffer.concat([decipher.update(Buffer.from(cipherBytes)), decipher.final()]);
        return new Uint8Array(pt);
      },
    },
  };
  const encGcm = lib.encryptText(secretJson, "gcm-pin");
  assert(encGcm.startsWith("gcm1:"));
  assert(!encGcm.includes("sec_ck2"));
  assert.strictEqual(lib.decryptText(encGcm, "gcm-pin"), secretJson);
  assert.strictEqual(lib.decryptText(encGcm, "other-pin"), "");
  delete global.$crypto;
  console.log("✓ Encrypted vault storage (CTR + AES-256-GCM) passed");

  // 3. iOS NSHTTPURLResponse 多条 Set-Cookie 逗号合并切分测试
  const combinedSetCookie =
    "_m_h5_tk=deadbeef999_1764140000000; Max-Age=604800; Expires=Thu, 03-Dec-2026 02:30:00 GMT; Domain=.taobao.com; Path=/; Secure, _m_h5_tk_enc=enc987654321; Max-Age=604800; Expires=Thu, 03-Dec-2026 02:30:00 GMT; Domain=.taobao.com; Path=/; Secure";
  const jar = { unb: "10086", cookie2: "ck2" };
  const changed = lib.absorbSetCookiesFromHeaders({ "Set-Cookie": combinedSetCookie }, jar);
  assert.strictEqual(changed, true);
  assert.strictEqual(jar._m_h5_tk, "deadbeef999_1764140000000");
  assert.strictEqual(jar._m_h5_tk_enc, "enc987654321");
  console.log("✓ Set-Cookie multi-header comma splitting passed");

  // 4. 捕获请求与端到端 MTOP 令牌续期 + 包裹通知流程测试
  const store = {};
  const notifications = [];
  global.$persistentStore = {
    read: (k) => store[k] || "",
    write: (v, k) => {
      if (v === undefined || v === null) delete store[k];
      else store[k] = String(v);
      return true;
    },
  };
  global.$notification = {
    post: (title, subtitle, content, attach) => {
      notifications.push({ title, subtitle, content, attach });
    },
  };

  const cfg = lib.parseConfig({
    capture_cookie: true,
    notify_empty: false,
    open_target: "cainiao://desktop/station_code",
    vault_pin: "unit-test-pin",
    manual_cookie: "",
  });

  // 4a. 匿名请求不应误存
  global.$request = {
    url: "https://h5.m.taobao.com/",
    headers: { Cookie: "cna=xyz; cookie2=anon123" },
  };
  lib.handleCaptureRequest(cfg, () => {});
  assert.strictEqual(notifications.length, 0);

  // 4b. 登录后请求应加密保存并弹 1 次通知（连续第二次同账号不刷屏）
  global.$request = {
    url: "https://h5api.m.taobao.com/h5/mtop.user.getusersimple/1.0/",
    headers: { Cookie: "unb=22099887766; cookie2=real_ck2; sgcookie=E100abc; tracknick=joy_user" },
  };
  lib.handleCaptureRequest(cfg, () => {});
  lib.handleCaptureRequest(cfg, () => {});
  assert.strictEqual(notifications.length, 1);
  assert(notifications[0].title.includes("捕获成功"));
  delete global.$request;

  // 4c. 模拟首次无 _m_h5_tk -> 返回 FAIL_SYS_TOKEN_EMPTY 下发新 token -> 第二次验签成功并返回包裹
  notifications.length = 0;
  let httpCalls = 0;
  global.$httpClient = {
    get(opts, cb) {
      httpCalls++;
      assert.strictEqual(opts.node, "DIRECT");
      const u = new URL(opts.url);
      const t = u.searchParams.get("t");
      const sign = u.searchParams.get("sign");
      const dataParam = u.searchParams.get("data");

      if (httpCalls === 1) {
        cb(
          null,
          {
            status: 200,
            headers: {
              "set-cookie":
                "_m_h5_tk=freshTokenAbc_1764150000000; Expires=Thu, 03-Dec-2026 10:00:00 GMT; Path=/, _m_h5_tk_enc=freshEncXyz; Path=/",
            },
          },
          JSON.stringify({ ret: ["FAIL_SYS_TOKEN_EMPTY::令牌为空"] })
        );
        return;
      }

      const expectedSign = nodeMd5(`freshTokenAbc&${t}&12574478&${dataParam}`);
      assert.strictEqual(sign, expectedSign, "MTOP retry signature mismatch");
      assert(opts.headers.Cookie.includes("_m_h5_tk=freshTokenAbc_1764150000000"));
      assert(opts.headers.Cookie.includes("_m_h5_tk_enc=freshEncXyz"));

      cb(
        null,
        { status: 200, headers: {} },
        JSON.stringify({
          ret: ["SUCCESS::调用成功"],
          data: {
            totalPage: 1,
            packages: [
              {
                mailNo: "YT1000001",
                partnerName: "圆通速递",
                logisticsStatus: "AGENT_SIGN",
                logisticsStatusDesc: "待取件",
                feature: { recommendPackageTitle: "无线蓝牙降噪耳机保护壳" },
                packageStation: {
                  stationId: "ST01",
                  stationName: "菜鸟驿站·阳光花园3栋店",
                  authCode: "3-2-1048",
                },
              },
              {
                mailNo: "ZT1000002",
                partnerName: "中通快递",
                logisticsStatus: "AGENT_SIGN",
                logisticsStatusDesc: "驿站代收",
                feature: { recommendPackageTitle: "浓缩咖啡豆500g" },
                packageStation: {
                  stationId: "ST01",
                  stationName: "菜鸟驿站·阳光花园3栋店",
                  authCode: "8-1-5520",
                },
              },
              {
                mailNo: "SF1000003",
                partnerName: "顺丰速运",
                logisticsStatus: "TRANSPORT",
                logisticsStatusDesc: "运输中",
                feature: { recommendPackageTitle: "机械键盘轴体" },
              },
              {
                mailNo: "JD1000004",
                partnerName: "京东快递",
                logisticsStatus: "SIGN",
                logisticsStatusDesc: "已签收",
                packageStation: {
                  stationId: "ST01",
                  stationName: "菜鸟驿站·阳光花园3栋店",
                  authCode: "1-1-0001",
                },
              },
            ],
          },
        })
      );
    },
  };

  await new Promise((resolve) => lib.runDailyCheck(cfg, resolve));
  assert.strictEqual(httpCalls, 2);
  assert.strictEqual(notifications.length, 1);
  assert.strictEqual(notifications[0].title, "📦 你有 2 个快递待取");
  assert(notifications[0].subtitle.includes("菜鸟驿站·阳光花园3栋店"));
  assert(notifications[0].subtitle.includes("另有 1 件在途"));
  assert(notifications[0].content.includes("【3-2-1048】圆通速递"));
  assert(notifications[0].content.includes("【8-1-5520】中通快递"));
  assert(!notifications[0].content.includes("1-1-0001"));
  assert.strictEqual(notifications[0].attach.clipboard, "3-2-1048 8-1-5520");
  assert.strictEqual(notifications[0].attach.openUrl, "cainiao://desktop/station_code");
  console.log("✓ End-to-end MTOP token refresh + pending parcel notification passed");

  // 5. 测试无待取件时：定时任务静默 vs 手动触发提示
  notifications.length = 0;
  global.$httpClient.get = (opts, cb) => {
    cb(
      null,
      { status: 200, headers: {} },
      JSON.stringify({
        ret: ["SUCCESS::调用成功"],
        data: {
          totalPage: 1,
          packages: [
            {
              mailNo: "SF1000003",
              partnerName: "顺丰速运",
              logisticsStatus: "TRANSPORT",
              logisticsStatusDesc: "运输中",
            },
          ],
        },
      })
    );
  };

  global.$script = { name: "菜鸟驿站每日待取检测" };
  await new Promise((resolve) => lib.runDailyCheck(cfg, resolve));
  assert.strictEqual(notifications.length, 0, "Cron should stay silent when 0 pending parcels");

  global.$script = { name: "立即检测一次待取快递" };
  await new Promise((resolve) => lib.runDailyCheck(cfg, resolve));
  assert.strictEqual(notifications.length, 1, "Manual generic run should notify even when 0 pending");
  assert(notifications[0].title.includes("今日暂无待取快递"));
  console.log("✓ Silent cron vs verbose manual trigger behavior passed");

  // 6. 常开静默捕获去重、存量 false 兼容 & 过期恢复通知测试
  const defaultCfg = lib.parseConfig({});
  assert.strictEqual(defaultCfg.disableCapture, false, "disable_capture should default to false");
  assert.strictEqual(defaultCfg.captureCookie, true, "captureCookie should default to true");

  // 6a. 存量用户已保存 capture_cookie=false 时，仍应恒常捕获（不被旧参数阻断）
  notifications.length = 0;
  const legacyFalseCfg = lib.parseConfig({
    capture_cookie: false,
    vault_pin: "unit-test-pin-legacy-false",
  });
  assert.strictEqual(legacyFalseCfg.disableCapture, false, "Legacy capture_cookie=false must not disable capture");
  global.$request = {
    url: "https://h5.m.taobao.com/mlapp/olist.html",
    headers: { Cookie: "unb=77777; cookie2=ck_legacy_ok; tracknick=legacy_user" },
  };
  lib.handleCaptureRequest(legacyFalseCfg, () => {});
  assert.strictEqual(notifications.length, 1, "Legacy capture_cookie=false should still capture and notify on first auth");
  assert(notifications[0].title.includes("捕获成功"));

  // 6b. 仅当显式开启逃生阀 disable_capture=true 时才停用捕获
  notifications.length = 0;
  const disabledCfg = lib.parseConfig({
    disable_capture: true,
    vault_pin: "unit-test-pin-disabled",
  });
  assert.strictEqual(disabledCfg.disableCapture, true);
  global.$request = {
    url: "https://h5.m.taobao.com/mlapp/olist.html",
    headers: { Cookie: "unb=99999; cookie2=ck_disabled; tracknick=bob" },
  };
  lib.handleCaptureRequest(disabledCfg, () => {});
  assert.strictEqual(notifications.length, 0, "Explicit disable_capture=true should skip capture and not notify");

  // 6c. 已有有效 CK 时：相同 CK 与更新 CK 均静默，不弹通知（即使超过 60s）
  const silentCfg = lib.parseConfig({
    vault_pin: "unit-test-pin-silent",
  });
  global.$request = {
    url: "https://h5.m.taobao.com/mlapp/olist.html",
    headers: { Cookie: "unb=220011; cookie2=ck_v1; sgcookie=sg_v1; _m_h5_tk=tk1_100" },
  };
  lib.handleCaptureRequest(silentCfg, () => {});
  assert.strictEqual(notifications.length, 1, "First capture (from empty) should notify once");
  assert(notifications[0].title.includes("捕获成功"));

  // 同 CK 再触发 -> 静默
  notifications.length = 0;
  lib.handleCaptureRequest(silentCfg, () => {});
  assert.strictEqual(notifications.length, 0, "Unchanged CK should stay silent");

  // 正常状态下 CK 轮换变化 -> 静默保存，不弹通知
  global.$request = {
    url: "https://h5api.m.taobao.com/h5/mtop.user.getusersimple/1.0/",
    headers: { Cookie: "unb=220011; cookie2=ck_v2; sgcookie=sg_v2; _m_h5_tk=tk2_200" },
  };
  lib.handleCaptureRequest(silentCfg, () => {});
  assert.strictEqual(notifications.length, 0, "Routine CK update while active should stay silent");

  // 7. session_expired 通知 openUrl（淘宝 App scheme + HTTPS 兜底常量）与文案断言 + 过期后一键恢复测试
  assert.strictEqual(lib.SESSION_RECOVERY_URL, "x-safari-https://h5.m.taobao.com/mlapp/olist.html");
  assert.strictEqual(lib.SESSION_RECOVERY_FALLBACK_URL, "https://h5.m.taobao.com/mlapp/olist.html");
  notifications.length = 0;
  global.$script = { name: "菜鸟驿站每日待取检测", type: "cron" };
  global.$httpClient.get = (opts, cb) => {
    cb(
      null,
      { status: 200, headers: {} },
      JSON.stringify({ ret: ["FAIL_SYS_SESSION_EXPIRED::Session过期"] })
    );
  };
  await new Promise((resolve) => lib.runDailyCheck(silentCfg, resolve));
  assert.strictEqual(notifications.length, 1, "session_expired should send 1 notification");
  assert(notifications[0].title.includes("已过期"));
  assert.strictEqual(notifications[0].attach.openUrl, lib.SESSION_RECOVERY_URL);
  assert(notifications[0].content.includes("加载完成"));
  assert(notifications[0].content.includes("关闭"));
  assert.strictEqual(lib.readMeta(silentCfg).expired, true, "session_expired should mark meta.expired=true");

  // 7b. 过期状态下若仍发送完全未变化的旧 CK -> 不误报恢复
  notifications.length = 0;
  global.$request = {
    url: "https://h5.m.taobao.com/mlapp/olist.html",
    headers: { Cookie: "unb=220011; cookie2=ck_v2; sgcookie=sg_v2; _m_h5_tk=tk2_200" },
  };
  lib.handleCaptureRequest(silentCfg, () => {});
  assert.strictEqual(notifications.length, 0, "Unchanged expired CK should not trigger recovery notification");
  assert.strictEqual(lib.readMeta(silentCfg).expired, true);

  // 7c. 过期状态下收到新 CK -> 清除 expired 并弹 1 次恢复通知，随后再次同 CK 静默
  global.$request = {
    url: "https://h5.m.taobao.com/mlapp/olist.html",
    headers: { Cookie: "unb=220011; cookie2=ck_v3_fresh; sgcookie=sg_v3_fresh; _m_h5_tk=tk3_300" },
  };
  lib.handleCaptureRequest(silentCfg, () => {});
  assert.strictEqual(notifications.length, 1, "Fresh CK after expiry should notify once");
  assert(notifications[0].title.includes("已恢复"));
  assert.strictEqual(lib.readMeta(silentCfg).expired, false);

  lib.handleCaptureRequest(silentCfg, () => {});
  assert.strictEqual(notifications.length, 1, "Second capture after recovery should stay silent");
  delete global.$request;
  console.log("✓ Silent capture dedup, session_expired openUrl & recovery notification passed");

  // 8. 定时保活触发判定（手动触发不得在保活时段误判）+ 延寿 + 风控停手测试
  notifications.length = 0;

  // 8.0 触发判定矩阵（与当前墙钟时间无关，手动 generic 永不误判为保活）
  global.$script = { name: "菜鸟登录态定时保活", type: "cron" };
  assert.strictEqual(lib.isKeepAliveTrigger(), true, "Cron keep-alive script must match isKeepAliveTrigger");
  assert.strictEqual(lib.isManualTrigger(), false);

  global.$script = { name: "立即检测一次待取快递", type: "generic" };
  assert.strictEqual(lib.isManualTrigger(), true, "Generic manual trigger must match isManualTrigger");
  assert.strictEqual(lib.isKeepAliveTrigger(), false, "Manual generic run must never be misclassified as keep-alive");

  global.$script = { name: "菜鸟登录态定时保活", type: "generic" };
  assert.strictEqual(lib.isManualTrigger(), true, "Any generic type must be treated as manual");
  assert.strictEqual(lib.isKeepAliveTrigger(), false, "Generic type must not trigger keep-alive even if name has 保活");

  global.$script = { name: "菜鸟驿站每日待取检测", type: "cron" };
  assert.strictEqual(lib.isKeepAliveTrigger(), false);
  assert.strictEqual(lib.isManualTrigger(), false);

  global.$script = { name: "菜鸟登录态定时保活", type: "cron" };

  // 8a. 正常保活：最小分页 pageSize=1，吸收 Set-Cookie 并静默回写
  let keepAliveCalls = 0;
  global.$httpClient.get = (opts, cb) => {
    keepAliveCalls++;
    const u = new URL(opts.url);
    const dataObj = JSON.parse(u.searchParams.get("data"));
    assert.strictEqual(dataObj.pageSize, 1);
    assert.strictEqual(dataObj.currentPage, 1);
    cb(
      null,
      {
        status: 200,
        headers: {
          "Set-Cookie": "_m_h5_tk=keepaliveTk_999; Path=/, _m_h5_tk_enc=keepaliveEnc; Path=/",
        },
      },
      JSON.stringify({ ret: ["SUCCESS::调用成功"], data: { totalPage: 1, packages: [] } })
    );
  };
  const kaOk = await new Promise((resolve) => lib.runKeepAlive(silentCfg, resolve));
  assert.strictEqual(keepAliveCalls, 1);
  assert.strictEqual(kaOk.title, "保活成功");
  assert.strictEqual(notifications.length, 0, "Keep-alive success must stay silent");

  // 验证回写生效：下次请求携带新 _m_h5_tk
  let seenCookie = "";
  global.$httpClient.get = (opts, cb) => {
    seenCookie = opts.headers.Cookie || "";
    cb(null, { status: 200, headers: {} }, JSON.stringify({ ret: ["SUCCESS::调用成功"], data: { packages: [] } }));
  };
  await new Promise((resolve) => lib.runKeepAlive(silentCfg, resolve));
  assert(seenCookie.includes("_m_h5_tk=keepaliveTk_999"), "Keep-alive should persist refreshed Set-Cookie");

  // 8b. 命中 RGV587 风控：立即停手（仅 1 次请求，不重试，不发通知）
  keepAliveCalls = 0;
  global.$httpClient.get = (opts, cb) => {
    keepAliveCalls++;
    cb(
      null,
      { status: 200, headers: {} },
      JSON.stringify({ ret: ["RGV587_ERROR::RGV587_ERROR::哎哟喂,被挤爆啦,请稍后重试"] })
    );
  };
  const kaRisk1 = await new Promise((resolve) => lib.runKeepAlive(silentCfg, resolve));
  assert.strictEqual(keepAliveCalls, 1, "RGV587 must stop immediately without retry");
  assert.strictEqual(kaRisk1.title, "保活风控停手");
  assert.strictEqual(notifications.length, 0);

  // 8c. JSON 体中 punish 出现在 >300 字符之后：同样立即停手
  keepAliveCalls = 0;
  const padding = "x".repeat(400);
  global.$httpClient.get = (opts, cb) => {
    keepAliveCalls++;
    cb(
      null,
      { status: 200, headers: {} },
      JSON.stringify({
        ret: ["FAIL_SYS_USER_VALIDATE::验证"],
        data: { pad: padding, url: "https://h5api.m.taobao.com/h5/_____tmd_____/punish?x5secdata=abc" },
      })
    );
  };
  const kaRisk2 = await new Promise((resolve) => lib.runKeepAlive(silentCfg, resolve));
  assert.strictEqual(keepAliveCalls, 1, "Late punish URL in JSON must stop immediately without retry");
  assert.strictEqual(kaRisk2.title, "保活风控停手");
  assert.strictEqual(notifications.length, 0);

  // 8d. 非 JSON HTML punish 页面：同样立即停手
  keepAliveCalls = 0;
  global.$httpClient.get = (opts, cb) => {
    keepAliveCalls++;
    cb(null, { status: 200, headers: {} }, "<html><body>punish slider required</body></html>");
  };
  const kaRisk3 = await new Promise((resolve) => lib.runKeepAlive(silentCfg, resolve));
  assert.strictEqual(keepAliveCalls, 1, "HTML punish response must stop immediately without retry");
  assert.strictEqual(kaRisk3.title, "保活风控停手");
  assert.strictEqual(notifications.length, 0);

  // 8e. 保活遇到 session_expired：立即停手并标记 expired=true，不发打扰通知
  keepAliveCalls = 0;
  global.$httpClient.get = (opts, cb) => {
    keepAliveCalls++;
    cb(null, { status: 200, headers: {} }, JSON.stringify({ ret: ["FAIL_SYS_SESSION_EXPIRED::过期"] }));
  };
  const kaExp = await new Promise((resolve) => lib.runKeepAlive(silentCfg, resolve));
  assert.strictEqual(keepAliveCalls, 1);
  assert.strictEqual(kaExp.title, "保活登录态过期");
  assert.strictEqual(lib.readMeta(silentCfg).expired, true);
  assert.strictEqual(notifications.length, 0);

  // 8f. manual_cookie 优先逻辑不变（保活期间不覆盖 vault）
  const manualCfg = lib.parseConfig({
    vault_pin: "unit-test-pin-silent",
    manual_cookie: "unb=88888; cookie2=manual_ck2; _m_h5_tk=manual_tk_1",
  });
  let manualSeenCookie = "";
  global.$httpClient.get = (opts, cb) => {
    manualSeenCookie = opts.headers.Cookie || "";
    cb(
      null,
      { status: 200, headers: { "Set-Cookie": "_m_h5_tk=shouldNotOverwriteVault_2; Path=/" } },
      JSON.stringify({ ret: ["SUCCESS::调用成功"], data: { packages: [] } })
    );
  };
  await new Promise((resolve) => lib.runKeepAlive(manualCfg, resolve));
  assert(manualSeenCookie.includes("cookie2=manual_ck2"), "manual_cookie must take precedence");
  console.log("✓ Keep-alive Set-Cookie refresh, risk immediate-stop (RGV587/punish) & manual_cookie precedence passed");

  console.log("\nALL TESTS PASSED!");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
