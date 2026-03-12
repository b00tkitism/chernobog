import json

import ida_auto
import ida_bytes
import ida_funcs
import ida_gdl
import ida_kernwin
import ida_name
import ida_xref
import idc


FUNC_EA = 0xFD7C
DISPATCH_TABLE_EA = 0x404D0
MAX_OPCODE = 0x100
REPORT_PATH = "/tmp/libf2cvm_vm_handlers.json"


def log(msg):
    print("[libf2cvm] %s" % msg)


def insn_text(ea):
    line = idc.generate_disasm_line(ea, 0) or ""
    return ida_kernwin.tag_remove(line)


def prev_heads(ea, count):
    out = []
    cur = ea
    for _ in range(count):
        cur = idc.prev_head(cur, 0)
        if cur == idc.BADADDR:
            break
        out.append(cur)
    return out


def read_qword(ea):
    if ida_bytes.get_item_size(ea) != 8:
        ida_bytes.create_qword(ea, 8)
    return ida_bytes.get_qword(ea)


def set_name_safe(ea, name):
    flags = ida_name.SN_NOCHECK | ida_name.SN_NOWARN | ida_name.SN_FORCE
    ida_name.set_name(ea, name, flags)


class DispatcherAnalyzer(object):
    def __init__(self, func_ea, table_ea, max_opcode=0x100):
        self.func_ea = func_ea
        self.table_ea = table_ea
        self.max_opcode = max_opcode
        self.func = ida_funcs.get_func(func_ea)
        if not self.func:
            raise RuntimeError("No function at 0x%x" % func_ea)
        self.flow = ida_gdl.FlowChart(self.func)
        self.blocks = list(self.flow)
        self.block_by_start = {blk.start_ea: blk for blk in self.blocks}
        self.jump_targets = {}
        self.dispatch_blocks = set()
        self.handler_blocks = {}

    def in_func(self, ea):
        return self.func.start_ea <= ea < self.func.end_ea

    def read_jump_table(self):
        seen = set()
        invalid_streak = 0
        for opcode in range(self.max_opcode):
            slot_ea = self.table_ea + opcode * 8
            target = read_qword(slot_ea)
            if self.in_func(target):
                self.jump_targets[opcode] = target
                seen.add(target)
                invalid_streak = 0
                ida_bytes.set_cmt(slot_ea, "opcode 0x%02X -> 0x%X" % (opcode, target), 0)
                ida_auto.auto_make_code(target)
            else:
                invalid_streak += 1
                if opcode >= 0x20 and invalid_streak >= 16:
                    break
        log("Recovered %d opcode targets (%d unique handlers)" % (len(self.jump_targets), len(seen)))

    def is_dispatch_block(self, blk):
        end = idc.prev_head(blk.end_ea, blk.start_ea)
        if end == idc.BADADDR or idc.print_insn_mnem(end) != "br":
            return False
        window = [insn_text(ea).lower() for ea in reversed(prev_heads(end, 6))] + [insn_text(end).lower()]
        joined = "\n".join(window)
        return (
            "and" in joined
            and "#0xff" in joined
            and "ldr" in joined
            and "lsl #3" in joined
            and "br" in joined
        )

    def collect_dispatch_blocks(self):
        for blk in self.blocks:
            if self.is_dispatch_block(blk):
                self.dispatch_blocks.add(blk.start_ea)
                ida_bytes.set_cmt(blk.start_ea, "VM dispatcher tail", 0)
        log("Identified %d dispatcher blocks" % len(self.dispatch_blocks))

    def block_for_ea(self, ea):
        for blk in self.blocks:
            if blk.start_ea <= ea < blk.end_ea:
                return blk
        return None

    def trace_handler(self, entry_ea):
        entry_blk = self.block_for_ea(entry_ea)
        if not entry_blk:
            return []
        seen = set()
        work = [entry_blk]
        out = []
        while work:
            blk = work.pop()
            if blk.start_ea in seen:
                continue
            seen.add(blk.start_ea)
            out.append(blk)
            if blk.start_ea in self.dispatch_blocks and blk.start_ea != entry_blk.start_ea:
                continue
            for succ in blk.succs():
                if succ.start_ea in self.dispatch_blocks:
                    out.append(succ)
                    continue
                if succ.start_ea not in seen:
                    work.append(succ)
        return out

    def annotate_handlers(self):
        grouped = {}
        for opcode, target in self.jump_targets.items():
            grouped.setdefault(target, []).append(opcode)

        for idx, (target, opcodes) in enumerate(sorted(grouped.items())):
            blocks = self.trace_handler(target)
            self.handler_blocks[target] = [blk.start_ea for blk in blocks]
            set_name_safe(target, "vmop_%02X" % opcodes[0])
            ida_bytes.set_cmt(
                target,
                "VM handler for opcode(s): %s" % ", ".join("0x%02X" % x for x in opcodes),
                1,
            )
            ida_bytes.set_cmt(
                target,
                "libf2cvm VM handler; %d basic block(s) traced" % len(blocks),
                0,
            )
            idc.set_color(target, idc.CIC_ITEM, 0xEFD5B3)
            for opcode in opcodes:
                ida_xref.add_cref(self.func_ea, target, ida_xref.fl_JN)
            if idx < 16:
                log("opcode(s) %s -> 0x%X (%d block(s))" % (
                    ", ".join("0x%02X" % x for x in opcodes),
                    target,
                    len(blocks),
                ))

    def write_report(self):
        grouped = {}
        for opcode, target in self.jump_targets.items():
            grouped.setdefault(target, []).append(opcode)
        report = {
            "function_ea": self.func_ea,
            "table_ea": self.table_ea,
            "handlers": [
                {
                    "entry_ea": target,
                    "name": idc.get_name(target),
                    "opcodes": opcodes,
                    "blocks": self.handler_blocks.get(target, []),
                }
                for target, opcodes in sorted(grouped.items())
            ],
        }
        with open(REPORT_PATH, "w") as fp:
            json.dump(report, fp, indent=2)
        log("Wrote report to %s" % REPORT_PATH)

    def run(self):
        self.read_jump_table()
        self.collect_dispatch_blocks()
        self.annotate_handlers()
        self.write_report()
        ida_auto.auto_wait()
        log("Done")


def main():
    analyzer = DispatcherAnalyzer(FUNC_EA, DISPATCH_TABLE_EA, MAX_OPCODE)
    analyzer.run()


if __name__ == "__main__":
    main()
