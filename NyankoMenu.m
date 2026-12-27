// NyankoMenu.m — にゃんこ大戦争 注入用dylib (arm64 / iOS 15+)
// 機能: 即勝利(600msループ, 32400+0x3FEB8) / 猫缶メモリサーチ書換
#import <UIKit/UIKit.h>
#import <mach/mach.h>
#import <mach/mach_vm.h>
#import <mach/vm_region.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <stdlib.h>
#import <string.h>

// ================= メモリ走査 =================
static uint32_t gAnchor = 32400;     // 検索アンカー(JP版)
static uint32_t gWinOff = 0x3FEB8;   // 即勝利フラグ
static NSMutableArray *gHits = nil;

static kern_return_t regionInfo(uint64_t addr, uint64_t *base, uint64_t *size, int *prot) {
    mach_vm_address_t a = addr;
    mach_vm_size_t sz = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t obj = MACH_PORT_NULL;
    kern_return_t kr = mach_vm_region(mach_task_self(), &a, &sz, VM_REGION_BASIC_INFO_64,
                                      (vm_region_info_t)&info, &cnt, &obj);
    if (kr != KERN_SUCCESS) return kr;
    if (base) *base = a;
    if (size) *size = sz;
    if (prot) *prot = info.protection;
    return KERN_SUCCESS;
}
static BOOL rd32(uint64_t addr, uint32_t *out) {
    uint64_t b, s; int p;
    if (regionInfo(addr, &b, &s, &p) != KERN_SUCCESS) return NO;
    if (addr < b || addr + 4 > b + s) return NO;
    if (p & VM_PROT_READ)  { memcpy(out, (void *)addr, 4); return YES; }
    return NO;
}
static BOOL wr32(uint64_t addr, uint32_t val) {
    uint64_t b, s; int p;
    if (regionInfo(addr, &b, &s, &p) != KERN_SUCCESS) return NO;
    if (!(p & VM_PROT_WRITE)) return NO;
    if (addr < b || addr + 4 > b + s) return NO;
    memcpy((void *)addr, &val, 4);
    return YES;
}

// メイン実行ファイルの書込み可能セグメントだけ高速スキャン
static NSArray *scanMainImage(uint32_t value) {
    NSMutableArray *res = [NSMutableArray array];
    const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(0);
    if (!mh || mh->magic != MH_MAGIC_64) return res;
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    const struct load_command *lc = (const struct load_command *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if ((seg->initprot & VM_PROT_WRITE) && seg->vmsize > 0 && seg->vmsize < (1ull << 28)) {
                uint64_t start = seg->vmaddr + slide;
                uint8_t *buf = malloc((size_t)seg->vmsize);
                if (buf) {
                    mach_vm_size_t got = 0;
                    if (vm_read_overwrite(mach_task_self(), start, seg->vmsize,
                                          (vm_address_t)buf, &got) == KERN_SUCCESS) {
                        for (mach_vm_size_t j = 0; j + 4 <= got; j += 4) {
                            uint32_t v; memcpy(&v, buf + j, 4);
                            if (v == value) [res addObject:@(start + j)];
                        }
                    }
                    free(buf);
                }
            }
        }
        lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
    }
    return res;
}

// 書込み可能領域全体(≤64MB)から DWORD 検索
static NSArray *scanAllWritable(uint32_t value) {
    NSMutableArray *res = [NSMutableArray array];
    mach_vm_address_t addr = 0;
    while (1) {
        mach_vm_address_t a = addr;
        mach_vm_size_t sz = 0; uint32_t depth = 0;
        vm_region_submap_info_data_64_t info;
        mach_msg_type_number_t cnt = VM_REGION_SUBMAP_INFO_COUNT_64;
        if (mach_vm_region_recurse(mach_task_self(), &a, &sz, &depth,
                                   (vm_region_recurse_info_t)&info, &cnt) != KERN_SUCCESS) break;
        addr = a + sz;
        if (!(info.protection & VM_PROT_WRITE)) continue;
        if (sz > (1ull << 26)) continue;
        uint8_t *buf = malloc((size_t)sz);
        if (!buf) continue;
        mach_vm_size_t got = 0;
        if (vm_read_overwrite(mach_task_self(), a, sz, (vm_address_t)buf, &got) == KERN_SUCCESS) {
            for (mach_vm_size_t i = 0; i + 4 <= got; i += 4) {
                uint32_t v; memcpy(&v, buf + i, 4);
                if (v == value) [res addObject:@((uint64_t)a + i)];
            }
        }
        free(buf);
    }
    return res;
}

// ================= 即勝利ループ =================
static void winTick(void) {
    NSArray *hits = scanMainImage(gAnchor);
    for (NSNumber *n in hits) {
        uint64_t t = n.unsignedLongLongValue + gWinOff;
        uint64_t b, s; int p;
        if (regionInfo(t, &b, &s, &p) == KERN_SUCCESS && (p & VM_PROT_WRITE)) {
            wr32(t, 0); wr32(t, 0);
            break;                  // Lua版と同じく最初の1件だけ
        }
    }
}
static dispatch_source_t gTimer = nil;
static void setInstant(BOOL on) {
    if (gTimer) { dispatch_source_cancel(gTimer); gTimer = nil; }
    if (!on) return;
    dispatch_queue_t q = dispatch_queue_create("nyanko.win", DISPATCH_QUEUE_SERIAL);
    gTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, q);
    dispatch_source_set_timer(gTimer, dispatch_time(DISPATCH_TIME_NOW, 0),
                              600ull * NSEC_PER_MSEC, 50ull * NSEC_PER_MSEC);
    dispatch_source_set_event_handler(gTimer, ^{ winTick(); });
    dispatch_resume(gTimer);
}

// ================= UI =================
static UIWindow *gWin = nil;

static UIButton *mkBtn(NSString *t, id tgt, SEL sel, CGRect f) {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeCustom];
    b.frame = f;
    [b setTitle:t forState:UIControlStateNormal];
    [b setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont boldSystemFontOfSize:14];
    b.backgroundColor = [UIColor colorWithRed:0.20 green:0.45 blue:0.95 alpha:1];
    b.layer.cornerRadius = 8;
    [b addTarget:tgt action:sel forControlEvents:UIControlEventTouchUpInside];
    return b;
}
static UITextField *mkField(CGRect f, NSString *ph) {
    UITextField *t = [[UITextField alloc] initWithFrame:f];
    t.placeholder = ph;
    t.keyboardType = UIKeyboardTypeNumberPad;
    t.backgroundColor = [UIColor colorWithWhite:0.18 alpha:1];
    t.textColor = UIColor.whiteColor;
    t.font = [UIFont systemFontOfSize:14];
    t.layer.cornerRadius = 8;
    t.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 8, 1)];
    t.leftViewMode = UITextFieldViewModeAlways;
    return t;
}
static UILabel *mkLabel(CGRect f, NSString *t, CGFloat sz, UIColor *c) {
    UILabel *l = [[UILabel alloc] initWithFrame:f];
    l.text = t; l.textColor = c; l.font = [UIFont systemFontOfSize:sz];
    l.backgroundColor = UIColor.clearColor;
    return l;
}

@interface NyankoRootVC : UIViewController
+ (void)present;
@end

@implementation NyankoRootVC {
    UIView *_panel;
    UIButton *_fab;
    UITextField *_find, *_new;
    UILabel *_count;
    UISwitch *_sw;
}
- (UIView *)hitTest:(CGPoint)p withEvent:(UIEvent *)e {
    UIView *v = [super hitTest:p withEvent:e];
    return (v == self.view) ? nil : v;      // 背景はゲームに通す
}
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.clearColor;

    // フローティングボタン
    UIButton *fab = [UIButton buttonWithType:UIButtonTypeCustom];
    fab.frame = CGRectMake(24, 120, 56, 56);
    fab.backgroundColor = [UIColor colorWithRed:1.0 green:0.45 blue:0.2 alpha:0.95];
    [fab setTitle:@"猫" forState:UIControlStateNormal];
    fab.titleLabel.font = [UIFont boldSystemFontOfSize:22];
    fab.layer.cornerRadius = 28;
    [fab addTarget:self action:@selector(togglePanel) forControlEvents:UIControlEventTouchUpInside];
    [fab addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(drag:)]];
    _fab = fab;
    [self.view addSubview:fab];

    // パネル
    UIView *p = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 300, 300)];
    p.backgroundColor = [UIColor colorWithWhite:0.10 alpha:0.96];
    p.layer.cornerRadius = 16;
    p.hidden = YES;
    _panel = p;
    [self.view addSubview:p];

    [p addSubview:mkLabel(CGRectMake(14, 10, 220, 24), @"にゃんこメニュー", 17, UIColor.whiteColor)];
    UIButton *close = mkBtn(@"×", self, @selector(closePanel), CGRectMake(258, 8, 34, 30));
    close.backgroundColor = [UIColor colorWithWhite:0.25 alpha:1];
    [p addSubview:close];

    [p addSubview:mkLabel(CGRectMake(14, 50, 210, 24), @"即勝利 (600msループ)", 14, UIColor.whiteColor)];
    _sw = [[UISwitch alloc] initWithFrame:CGRectMake(232, 46, 51, 31)];
    [_sw addTarget:self action:@selector(swChanged) forControlEvents:UIControlEventValueChanged];
    [p addSubview:_sw];

    [p addSubview:mkLabel(CGRectMake(14, 88, 200, 22), @"猫缶サーチ", 14, UIColor.whiteColor)];
    _find = mkField(CGRectMake(14, 114, 128, 34), @"今の猫缶の数");
    _new  = mkField(CGRectMake(158, 114, 128, 34), @"変えたい数");
    [p addSubview:_find]; [p addSubview:_new];

    [p addSubview:mkBtn(@"検索", self, @selector(doSearch), CGRectMake(14, 156, 82, 36))];
    [p addSubview:mkBtn(@"絞込", self, @selector(doRefine), CGRectMake(104, 156, 82, 36))];
    [p addSubview:mkBtn(@"書込", self, @selector(doWrite), CGRectMake(194, 156, 92, 36))];

    _count = mkLabel(CGRectMake(14, 200, 270, 20), @"ヒット: 0", 12, [UIColor colorWithWhite:0.8 alpha:1]);
    [p addSubview:_count];

    UILabel *note = mkLabel(CGRectMake(14, 224, 272, 66),
        @"①今の数を入れて検索 → ②ゲームで猫缶を少し使う → 同じ欄に今の数を入れて絞込 → ③変えたい数を入れて書込", 11,
        [UIColor colorWithWhite:0.65 alpha:1]);
    note.numberOfLines = 0;
    [p addSubview:note];
}
- (void)viewDidAppear:(BOOL)animated { [super viewDidAppear:animated]; [self centerPanel]; }
- (void)centerPanel {
    CGRect b = self.view.bounds; CGSize s = _panel.bounds.size;
    _panel.frame = CGRectMake((b.size.width - s.width) / 2, (b.size.height - s.height) / 2 - 40, s.width, s.height);
}
- (void)drag:(UIPanGestureRecognizer *)g {
    CGPoint t = [g translationInView:self.view];
    CGPoint c = _fab.center; c.x += t.x; c.y += t.y;
    CGRect b = self.view.bounds;
    c.x = MAX(28, MIN(b.size.width - 28, c.x));
    c.y = MAX(28, MIN(b.size.height - 28, c.y));
    _fab.center = c;
    [g setTranslation:CGPointZero inView:self.view];
}
- (void)togglePanel { _panel.hidden = !_panel.hidden; if (!_panel.hidden) [self centerPanel]; }
- (void)closePanel { _panel.hidden = YES; [self.view endEditing:YES]; }
- (void)swChanged { setInstant(_sw.isOn); }

static BOOL parseNum(UITextField *f, uint32_t *out) {
    NSString *s = [[f.text stringByReplacingOccurrencesOfString:@"," withString:@""]
                   stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    if (s.length == 0) return NO;
    long long v = strtoll(s.UTF8String, NULL, 10);
    if (v < 0) return NO;
    *out = (uint32_t)v; return YES;
}
- (void)doSearch {
    uint32_t v;
    if (!parseNum(_find, &v)) { _count.text = @"今の猫缶の数を入力して"; return; }
    [self.view endEditing:YES]; _count.text = @"検索中…";
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        NSArray *r = scanAllWritable(v);
        dispatch_async(dispatch_get_main_queue(), ^{
            gHits = [r mutableCopy];
            self->_count.text = [NSString stringWithFormat:@"ヒット: %lu", (unsigned long)r.count];
        });
    });
}
- (void)doRefine {
    uint32_t v;
    if (!parseNum(_find, &v)) { _count.text = @"今の猫缶の数を入力して"; return; }
    [self.view endEditing:YES];
    NSMutableArray *keep = [NSMutableArray array];
    for (NSNumber *n in gHits) {
        uint32_t cur;
        if (rd32(n.unsignedLongLongValue, &cur) && cur == v) [keep addObject:n];
    }
    gHits = keep;
    _count.text = [NSString stringWithFormat:@"ヒット: %lu", (unsigned long)keep.count];
}
- (void)doWrite {
    uint32_t v;
    if (!parseNum(_new, &v)) { _count.text = @"変えたい数を入力して"; return; }
    if (gHits.count == 0) { _count.text = @"ヒット0（先に検索して）"; return; }
    [self.view endEditing:YES];
    NSUInteger ok = 0;
    for (NSNumber *n in gHits) if (wr32(n.unsignedLongLongValue, v)) ok++;
    _count.text = [NSString stringWithFormat:@"書込: %lu件 / ヒット%lu", (unsigned long)ok, (unsigned long)gHits.count];
}
+ (void)present {
    if (gWin) return;
    UIWindowScene *scene = nil;
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes)
        if ([s isKindOfClass:[UIWindowScene class]]) { scene = (UIWindowScene *)s; break; }
    UIWindow *w = scene ? [[UIWindow alloc] initWithWindowScene:scene]
                        : [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    w.windowLevel = UIWindowLevelAlert + 1;
    w.backgroundColor = UIColor.clearColor;
    w.rootViewController = [NyankoRootVC new];
    w.hidden = NO;
    gWin = w;
}
@end

__attribute__((constructor)) static void nyanko_init(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ [NyankoRootVC present]; });
}
