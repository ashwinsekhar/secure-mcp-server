-- Demo data: three warehouses and 50 invented items (generic hardware and office supplies).
-- Lives outside db/migration so production can leave it out: enable it by adding
-- classpath:db/demo to spring.flyway.locations. See docs/adr/0003.
--
-- Repeatable migration: Flyway re-runs it when this file changes, so every statement must be
-- idempotent. ON CONFLICT DO NOTHING keeps existing rows, including stock that has since moved.

INSERT INTO warehouses (code, name) VALUES
    ('NORTH',   'North Warehouse'),
    ('CENTRAL', 'Central Warehouse'),
    ('SOUTH',   'South Warehouse')
ON CONFLICT (code) DO NOTHING;

-- One row per item with its starting on-hand quantity per warehouse. NULL = not stocked there.
CREATE TEMPORARY TABLE demo_seed (
    sku      text,
    name     text,
    category text,
    unit     text,
    north    integer,
    central  integer,
    south    integer
) ON COMMIT DROP;

INSERT INTO demo_seed (sku, name, category, unit, north, central, south) VALUES
    -- Fasteners
    ('FST-1001', 'Wood screw 4 x 40 mm, zinc',            'Fasteners',  'box',   120,  340,   80),
    ('FST-1002', 'Wood screw 5 x 60 mm, zinc',            'Fasteners',  'box',    95,  210,   60),
    ('FST-1003', 'Machine bolt M8 x 50 mm',               'Fasteners',  'box',    40,  150, NULL),
    ('FST-1004', 'Hex nut M8, stainless',                 'Fasteners',  'box',    55,  175,   30),
    ('FST-1005', 'Flat washer M8, stainless',             'Fasteners',  'box',    60,  180,   35),
    ('FST-1006', 'Wall plug 8 mm, nylon',                 'Fasteners',  'pack',  200,  450,  150),
    ('FST-1007', 'Drywall anchor, self-drilling',         'Fasteners',  'pack',   75, NULL,   45),
    ('FST-1008', 'Cable tie 200 mm, black',               'Fasteners',  'pack',  300,  600,  250),
    -- Hand tools
    ('TL-2001',  'Claw hammer 450 g',                     'Hand tools', 'each',   25,   60,   18),
    ('TL-2002',  'Screwdriver set, 6 piece',              'Hand tools', 'each',   30,   75,   22),
    ('TL-2003',  'Adjustable wrench 250 mm',              'Hand tools', 'each',   20,   45, NULL),
    ('TL-2004',  'Tape measure 5 m',                      'Hand tools', 'each',   40,   90,   35),
    ('TL-2005',  'Utility knife, retractable',            'Hand tools', 'each',   50,  110,   40),
    ('TL-2006',  'Spirit level 600 mm',                   'Hand tools', 'each',   15,   35,   10),
    ('TL-2007',  'Combination pliers 200 mm',             'Hand tools', 'each',   22,   50,   16),
    ('TL-2008',  'Hex key set, metric, 9 piece',          'Hand tools', 'each',    0,   40,   12),
    -- Electrical
    ('EL-3001',  'Extension lead, 4 socket, 3 m',         'Electrical', 'each',   35,   80,   25),
    ('EL-3002',  'LED bulb E27, 9 W, warm white',         'Electrical', 'pack',  140,  320,  110),
    ('EL-3003',  'AA alkaline battery',                   'Electrical', 'pack',  220,  500,  180),
    ('EL-3004',  'AAA alkaline battery',                  'Electrical', 'pack',  180,  420,  150),
    ('EL-3005',  'Insulating tape 19 mm, black',          'Electrical', 'roll',   90,  200,   70),
    ('EL-3006',  'USB-C charging cable 1 m',              'Electrical', 'each',   65,  150, NULL),
    ('EL-3007',  'Desk lamp, adjustable arm',             'Electrical', 'each', NULL,   28,    9),
    -- Office supplies
    ('OF-4001',  'Ballpoint pen, blue',                   'Office',     'box',   150,  400,  120),
    ('OF-4002',  'Ballpoint pen, black',                  'Office',     'box',   140,  380,  110),
    ('OF-4003',  'Highlighter, assorted colours',         'Office',     'pack',   80,  190,   60),
    ('OF-4004',  'Permanent marker, black',               'Office',     'box',    70,  160,   50),
    ('OF-4005',  'Stapler, desktop',                      'Office',     'each',   30,   70,   20),
    ('OF-4006',  'Staples 26/6',                          'Office',     'box',   160,  350,  120),
    ('OF-4007',  'Paper clips 28 mm',                     'Office',     'box',   110,  260,   90),
    ('OF-4008',  'Binder clips 32 mm',                    'Office',     'box',    85,  200,   65),
    ('OF-4009',  'Sticky notes 76 x 76 mm, yellow',       'Office',     'pack',  190,  420,  160),
    ('OF-4010',  'Lever arch file A4',                    'Office',     'each',   60,  140,   45),
    ('OF-4011',  'Whiteboard marker set',                 'Office',     'pack',   45,  100,   30),
    ('OF-4012',  'Desk organiser, mesh',                  'Office',     'each',    8,   25, NULL),
    -- Paper
    ('PPR-5001', 'Copy paper A4 80 gsm',                  'Paper',      'ream',  400,  900,  350),
    ('PPR-5002', 'Copy paper A3 80 gsm',                  'Paper',      'ream',   60,  150,   40),
    ('PPR-5003', 'Spiral notebook A5, ruled',             'Paper',      'each',  130,  300,  100),
    ('PPR-5004', 'Envelope C5, white',                    'Paper',      'box',    50,  120,   40),
    ('PPR-5005', 'Label sheet A4, 21 per sheet',          'Paper',      'pack',   35,   90, NULL),
    -- Packaging
    ('PKG-6001', 'Cardboard box 400 x 300 x 300 mm',      'Packaging',  'pack',   70,  160,   55),
    ('PKG-6002', 'Packing tape 48 mm, clear',             'Packaging',  'roll',  210,  480,  170),
    ('PKG-6003', 'Bubble wrap 500 mm x 10 m',             'Packaging',  'roll',   40,   95,   30),
    ('PKG-6004', 'Stretch film 500 mm',                   'Packaging',  'roll',   25,   60,   20),
    ('PKG-6005', 'Padded envelope 220 x 340 mm',          'Packaging',  'box',  NULL,   75,   25),
    -- Safety
    ('SAF-7001', 'Nitrile gloves, size L',                'Safety',     'box',    90,  220,   75),
    ('SAF-7002', 'Safety glasses, clear',                 'Safety',     'each',   55,  130,   40),
    ('SAF-7003', 'Ear defenders',                         'Safety',     'each',   18,   45,   12),
    ('SAF-7004', 'High-visibility vest, size L',          'Safety',     'each',   35,   80,    0),
    ('SAF-7005', 'First aid kit, small office',           'Safety',     'each',   12,   30,    8);

INSERT INTO items (sku, name, category, unit)
SELECT sku, name, category, unit FROM demo_seed
ON CONFLICT (sku) DO NOTHING;

INSERT INTO stock_levels (item_id, warehouse_id, on_hand)
SELECT i.id, w.id, q.on_hand
FROM demo_seed s
CROSS JOIN LATERAL (VALUES ('NORTH', s.north), ('CENTRAL', s.central), ('SOUTH', s.south)) AS q (code, on_hand)
JOIN items i ON i.sku = s.sku
JOIN warehouses w ON w.code = q.code
WHERE q.on_hand IS NOT NULL
ON CONFLICT (item_id, warehouse_id) DO NOTHING;
