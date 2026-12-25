#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <netdb.h>
#import <sys/socket.h>
#import <arpa/inet.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <pthread.h>
#import <stdarg.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <ctype.h>

// Official RecFlare 2026 client version (recflare/patch-2026 / recflare/server).
// Change to @"20250718.01" or @"20230414" only if targeting those build families.
#ifndef RF_CLIENT_VERSION
#define RF_CLIENT_VERSION @"20260323.14"
#endif

#ifndef RF_CLIENT_BUILD
#define RF_CLIENT_BUILD @"20260323"
#endif

#pragma mark - Disk & NSLog Logging

static NSString *RFLogPath(void) {
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docs = paths.firstObject;
    if (!docs) return nil;
    return [docs stringByAppendingPathComponent:@"recflare_debug.log"];
}

static void RFResetLog(void) {
    NSString *logPath = RFLogPath();
    if (!logPath) return;
    [[NSFileManager defaultManager] removeItemAtPath:logPath error:nil];
}

static void RFAppendDiskLog(NSString *line) {
    NSString *logPath = RFLogPath();
    if (!logPath) return;
    NSData *data = [[line stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    if (!data) return;

    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:logPath];
    if (!fh) {
        [[NSFileManager defaultManager] createFileAtPath:logPath contents:data attributes:nil];
    } else {
        @try {
            [fh seekToEndOfFile];
            [fh writeData:data];
        } @catch (__unused NSException *e) {
        }
        [fh closeFile];
    }
}

static void RFLog(NSString *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);

    NSLog(@"[RecFlare] %@", msg);
    RFAppendDiskLog(msg);
}

#pragma mark - API-Only Host & Version Query Rewriting

static BOOL IsApiRecHost(NSString *host) {
    if (!host.length) return NO;
    NSString *lower = host.lowercaseString;
    if ([lower isEqualToString:@"api.rec.net"] ||
        [lower isEqualToString:@"ns.rec.net"] ||
        [lower isEqualToString:@"api.recroom.net"] ||
        [lower isEqualToString:@"ns.recroom.net"]) {
        return YES;
    }
    if ([lower hasSuffix:@".rec.net"] && [lower hasPrefix:@"api"]) return YES;
    if ([lower hasSuffix:@".recroom.net"] && [lower hasPrefix:@"api"]) return YES;
    return NO;
}

static NSString *RewriteApiHostString(NSString *host) {
    if (!IsApiRecHost(host)) return host;
    NSString *lower = host.lowercaseString;
    if ([lower hasPrefix:@"ns."]) return @"ns.recflare.net";
    return @"api.recflare.net";
}

static BOOL RewriteApiCString(const char *inStr, char *outBuf, size_t outCap) {
    if (!inStr || !outBuf || outCap == 0) return NO;
    NSString *ns = [NSString stringWithUTF8String:inStr];
    if (!ns) return NO;
    NSString *target = RewriteApiHostString(ns);
    if ([target isEqualToString:ns]) return NO;
    strlcpy(outBuf, target.UTF8String, outCap);
    return YES;
}

static NSURL *RewriteApiURL(NSURL *url) {
    if (![url isKindOfClass:[NSURL class]] || !url.host.length) return url;
    NSString *newHost = RewriteApiHostString(url.host);
    BOOL hostChanged = ![newHost isEqualToString:url.host];

    BOOL isRecFlareTarget = hostChanged || [url.host.lowercaseString hasSuffix:@"recflare.net"];
    if (!isRecFlareTarget) return url;

    NSURLComponents *comps = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
    if (!comps) return url;

    if (hostChanged) {
        comps.host = newHost;
    }

    // Rewrite version query parameters when calling RecFlare API endpoints.
    BOOL queryChanged = NO;
    if (comps.queryItems.count > 0) {
        NSMutableArray<NSURLQueryItem *> *items = [comps.queryItems mutableCopy];
        for (NSUInteger i = 0; i < items.count; i++) {
            NSString *k = items[i].name.lowercaseString;
            if ([k isEqualToString:@"v"] ||
                [k isEqualToString:@"version"] ||
                [k isEqualToString:@"clientversion"] ||
                [k isEqualToString:@"build"]) {
                NSString *newVal = [k isEqualToString:@"build"] ? RF_CLIENT_BUILD : RF_CLIENT_VERSION;
                if (![items[i].value isEqualToString:newVal]) {
                    items[i] = [NSURLQueryItem queryItemWithName:items[i].name value:newVal];
                    queryChanged = YES;
                }
            }
        }
        if (queryChanged) {
            comps.queryItems = items;
        }
    }

    if (hostChanged || queryChanged) {
        NSURL *rewritten = comps.URL;
        if (rewritten) {
            RFLog(@"[API] %@ -> %@", url.absoluteString, rewritten.absoluteString);
            return rewritten;
        }
    }
    return url;
}

#pragma mark - 64-bit Fishhook (API DNS + TLS Bypass)

struct RFRebinding {
    const char *name;
    void *replacement;
    void **replaced;
};

static int (*orig_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static void *(*orig_nw_endpoint_create_host)(const char *, const char *);
static OSStatus (*orig_SSLSetPeerDomainName)(void *, const char *, size_t);
static bool (*orig_SecTrustEvaluateWithError)(SecTrustRef, CFErrorRef *);
static OSStatus (*orig_SecTrustEvaluate)(SecTrustRef, SecTrustResultType *);

static int hook_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    if (!orig_getaddrinfo) orig_getaddrinfo = dlsym(RTLD_DEFAULT, "getaddrinfo");
    if (node && orig_getaddrinfo) {
        char buf[256];
        if (RewriteApiCString(node, buf, sizeof(buf))) {
            RFLog(@"[DNS] %s -> %s", node, buf);
            return orig_getaddrinfo(buf, service, hints, res);
        }
    }
    return orig_getaddrinfo ? orig_getaddrinfo(node, service, hints, res) : EAI_FAIL;
}

static void *hook_nw_endpoint_create_host(const char *hostname, const char *port) {
    if (!orig_nw_endpoint_create_host) orig_nw_endpoint_create_host = dlsym(RTLD_DEFAULT, "nw_endpoint_create_host");
    if (hostname && orig_nw_endpoint_create_host) {
        char buf[256];
        if (RewriteApiCString(hostname, buf, sizeof(buf))) {
            RFLog(@"[NW] %s -> %s:%s", hostname, buf, port ?: "");
            return orig_nw_endpoint_create_host(buf, port);
        }
    }
    return orig_nw_endpoint_create_host ? orig_nw_endpoint_create_host(hostname, port) : NULL;
}

static OSStatus hook_SSLSetPeerDomainName(void *context, const char *peerName, size_t peerNameLen) {
    if (!orig_SSLSetPeerDomainName) orig_SSLSetPeerDomainName = dlsym(RTLD_DEFAULT, "SSLSetPeerDomainName");
    if (peerName && peerNameLen > 0 && orig_SSLSetPeerDomainName) {
        char tmp[256];
        size_t n = MIN(peerNameLen, sizeof(tmp) - 1);
        memcpy(tmp, peerName, n);
        tmp[n] = 0;
        char buf[256];
        if (RewriteApiCString(tmp, buf, sizeof(buf))) {
            return orig_SSLSetPeerDomainName(context, buf, strlen(buf));
        }
    }
    return orig_SSLSetPeerDomainName ? orig_SSLSetPeerDomainName(context, peerName, peerNameLen) : errSecSuccess;
}

static bool hook_SecTrustEvaluateWithError(SecTrustRef trust, CFErrorRef *error) {
    if (error) *error = NULL;
    return true;
}

static OSStatus hook_SecTrustEvaluate(SecTrustRef trust, SecTrustResultType *result) {
    if (result) *result = kSecTrustResultProceed;
    return errSecSuccess;
}

static void RebindSection(struct RFRebinding *rebindings,
                          size_t count,
                          const struct section_64 *section,
                          intptr_t slide,
                          struct nlist_64 *symtab,
                          char *strtab,
                          uint32_t *indirect_symtab,
                          BOOL isDataConst) {
    if (!section || section->size == 0) return;
    uint32_t *indices = indirect_symtab + section->reserved1;
    void **bindings = (void **)((uintptr_t)slide + section->addr);
    for (uint32_t i = 0; i < section->size / sizeof(void *); i++) {
        uint32_t idx = indices[i];
        if (idx == INDIRECT_SYMBOL_ABS || idx == INDIRECT_SYMBOL_LOCAL ||
            idx == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) continue;
        char *name = strtab + symtab[idx].n_un.n_strx;
        if (name[0] == 0 || name[1] == 0) continue;
        for (size_t j = 0; j < count; j++) {
            if (strcmp(&name[1], rebindings[j].name) == 0) {
                if (isDataConst) {
                    vm_address_t page = (vm_address_t)(&bindings[i]) & ~(vm_page_size - 1);
                    if (vm_protect(mach_task_self(), page, vm_page_size, FALSE,
                                   VM_PROT_READ | VM_PROT_WRITE) != KERN_SUCCESS) break;
                }
                if (rebindings[j].replaced && !*rebindings[j].replaced) {
                    *rebindings[j].replaced = bindings[i];
                }
                bindings[i] = rebindings[j].replacement;
                break;
            }
        }
    }
}

static void DyldImageAdded(const struct mach_header *header, intptr_t slide) {
    Dl_info info = {0};
    if (dladdr((const void *)header, &info) && info.dli_fname) {
        if (strncmp(info.dli_fname, "/System/Library/", 16) == 0 ||
            strncmp(info.dli_fname, "/usr/lib/", 9) == 0) return;
    }
    if (!header || header->magic != MH_MAGIC_64) return;

    struct segment_command_64 *cmd = NULL, *linkedit = NULL;
    struct symtab_command *symtab_cmd = NULL;
    struct dysymtab_command *dysymtab_cmd = NULL;
    uintptr_t cur = (uintptr_t)header + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < header->ncmds; i++, cur += cmd->cmdsize) {
        cmd = (struct segment_command_64 *)cur;
        if (cmd->cmd == LC_SEGMENT_64 && strcmp(cmd->segname, SEG_LINKEDIT) == 0) linkedit = cmd;
        else if (cmd->cmd == LC_SYMTAB) symtab_cmd = (struct symtab_command *)cmd;
        else if (cmd->cmd == LC_DYSYMTAB) dysymtab_cmd = (struct dysymtab_command *)cmd;
    }
    if (!linkedit || !symtab_cmd || !dysymtab_cmd || !dysymtab_cmd->nindirectsyms) return;

    uintptr_t base = (uintptr_t)slide + linkedit->vmaddr - linkedit->fileoff;
    struct nlist_64 *symtab = (struct nlist_64 *)(base + symtab_cmd->symoff);
    char *strtab = (char *)(base + symtab_cmd->stroff);
    uint32_t *ind = (uint32_t *)(base + dysymtab_cmd->indirectsymoff);

    struct RFRebinding rebindings[] = {
        {"getaddrinfo", (void *)hook_getaddrinfo, (void **)&orig_getaddrinfo},
        {"nw_endpoint_create_host", (void *)hook_nw_endpoint_create_host, (void **)&orig_nw_endpoint_create_host},
        {"SSLSetPeerDomainName", (void *)hook_SSLSetPeerDomainName, (void **)&orig_SSLSetPeerDomainName},
        {"SecTrustEvaluateWithError", (void *)hook_SecTrustEvaluateWithError, (void **)&orig_SecTrustEvaluateWithError},
        {"SecTrustEvaluate", (void *)hook_SecTrustEvaluate, (void **)&orig_SecTrustEvaluate},
    };

    cur = (uintptr_t)header + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < header->ncmds; i++, cur += cmd->cmdsize) {
        cmd = (struct segment_command_64 *)cur;
        if (cmd->cmd != LC_SEGMENT_64) continue;
        BOOL isData = (strcmp(cmd->segname, SEG_DATA) == 0);
        BOOL isDataConst = (strcmp(cmd->segname, "__DATA_CONST") == 0);
        if (!isData && !isDataConst) continue;
        for (uint32_t j = 0; j < cmd->nsects; j++) {
            struct section_64 *sect = (struct section_64 *)(cur + sizeof(struct segment_command_64)) + j;
            uint32_t t = sect->flags & SECTION_TYPE;
            if (t == S_LAZY_SYMBOL_POINTERS || t == S_NON_LAZY_SYMBOL_POINTERS) {
                RebindSection(rebindings, 5, sect, slide, symtab, strtab, ind, isDataConst);
            }
        }
    }
}

#pragma mark - ObjC Version & API Request Hooks

static id (*orig_Bundle_objectForInfoDictionaryKey)(id, SEL, NSString *);
static id hook_Bundle_objectForInfoDictionaryKey(id self, SEL _cmd, NSString *key) {
    id val = orig_Bundle_objectForInfoDictionaryKey(self, _cmd, key);
    if (self == [NSBundle mainBundle]) {
        if ([key isEqualToString:@"CFBundleShortVersionString"]) return RF_CLIENT_VERSION;
        if ([key isEqualToString:@"CFBundleVersion"]) return RF_CLIENT_BUILD;
    }
    return val;
}

static id (*orig_Session_dataTaskWithRequest_comp)(id, SEL, NSURLRequest *, id);
static id hook_Session_dataTaskWithRequest_comp(id self, SEL _cmd, NSURLRequest *req, id comp) {
    if (req.URL) {
        NSURL *rewritten = RewriteApiURL(req.URL);
        BOOL isRecFlare = rewritten.host && [rewritten.host.lowercaseString hasSuffix:@"recflare.net"];
        if (rewritten != req.URL || isRecFlare) {
            NSMutableURLRequest *mreq = [req mutableCopy];
            mreq.URL = rewritten;
            [mreq setValue:RF_CLIENT_VERSION forHTTPHeaderField:@"X-RecFlare-Client-Version"];
            req = mreq;
        }
    }
    return orig_Session_dataTaskWithRequest_comp(self, _cmd, req, comp);
}

static void SwizzleInstance(Class cls, SEL sel, IMP imp, IMP *orig) {
    if (!cls || !sel || !imp) return;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;
    *orig = method_getImplementation(m);
    method_setImplementation(m, imp);
}

__attribute__((constructor))
static void RecFlareInit(void) {
    @autoreleasepool {
        RFResetLog();
        RFLog(@"Loaded API-only tweak (ver %@ / build %@)", RF_CLIENT_VERSION, RF_CLIENT_BUILD);
        SwizzleInstance([NSBundle class], @selector(objectForInfoDictionaryKey:),
                        (IMP)hook_Bundle_objectForInfoDictionaryKey,
                        (IMP *)&orig_Bundle_objectForInfoDictionaryKey);
        SwizzleInstance([NSURLSession class], @selector(dataTaskWithRequest:completionHandler:),
                        (IMP)hook_Session_dataTaskWithRequest_comp,
                        (IMP *)&orig_Session_dataTaskWithRequest_comp);
        _dyld_register_func_for_add_image(DyldImageAdded);
    }
}
