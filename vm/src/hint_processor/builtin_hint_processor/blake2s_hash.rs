pub const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

fn mix(a: u32, b: u32, c: u32, d: u32, m0: u32, m1: u32) -> (u32, u32, u32, u32) {
    let a = a.wrapping_add(b).wrapping_add(m0);
    let d = (d ^ a).rotate_right(16);
    let c = c.wrapping_add(d);
    let b = (b ^ c).rotate_right(12);
    let a = a.wrapping_add(b).wrapping_add(m1);
    let d = (d ^ a).rotate_right(8);
    let c = c.wrapping_add(d);
    let b = (b ^ c).rotate_right(7);
    (a, b, c, d)
}

fn blake_round(state: &mut [u32; 16], message: &[u32; 16], sigma: [usize; 16]) {
    (state[0], state[4], state[8], state[12]) = mix(
        state[0],
        state[4],
        state[8],
        state[12],
        message[sigma[0]],
        message[sigma[1]],
    );
    (state[1], state[5], state[9], state[13]) = mix(
        state[1],
        state[5],
        state[9],
        state[13],
        message[sigma[2]],
        message[sigma[3]],
    );
    (state[2], state[6], state[10], state[14]) = mix(
        state[2],
        state[6],
        state[10],
        state[14],
        message[sigma[4]],
        message[sigma[5]],
    );
    (state[3], state[7], state[11], state[15]) = mix(
        state[3],
        state[7],
        state[11],
        state[15],
        message[sigma[6]],
        message[sigma[7]],
    );
    (state[0], state[5], state[10], state[15]) = mix(
        state[0],
        state[5],
        state[10],
        state[15],
        message[sigma[8]],
        message[sigma[9]],
    );
    (state[1], state[6], state[11], state[12]) = mix(
        state[1],
        state[6],
        state[11],
        state[12],
        message[sigma[10]],
        message[sigma[11]],
    );
    (state[2], state[7], state[8], state[13]) = mix(
        state[2],
        state[7],
        state[8],
        state[13],
        message[sigma[12]],
        message[sigma[13]],
    );
    (state[3], state[4], state[9], state[14]) = mix(
        state[3],
        state[4],
        state[9],
        state[14],
        message[sigma[14]],
        message[sigma[15]],
    );
}

pub fn blake2s_compress(
    h: &[u32; 8],
    message: &[u32; 16],
    t0: u32,
    t1: u32,
    f0: u32,
    f1: u32,
) -> Vec<u32> {
    blake2s_compress_array(h, message, t0, t1, f0, f1).to_vec()
}

pub(crate) fn blake2s_compress_array(
    h: &[u32; 8],
    message: &[u32; 16],
    t0: u32,
    t1: u32,
    f0: u32,
    f1: u32,
) -> [u32; 8] {
    let mut state = [0; 16];
    state[..8].copy_from_slice(h);
    state[8..].copy_from_slice(&IV);
    state[12] ^= t0;
    state[13] ^= t1;
    state[14] ^= f0;
    state[15] ^= f1;
    for sigma_list in SIGMA {
        blake_round(&mut state, message, sigma_list);
    }
    std::array::from_fn(|i| h[i] ^ state[i] ^ state[8 + i])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake2s_last_node_empty_message() {
        let mut h = IV;
        const SEQUENTIAL_256_BIT_PARAMETERS: u32 = 0x01010020;
        h[0] ^= SEQUENTIAL_256_BIT_PARAMETERS;
        // Independent vector: hashlib.blake2s(b"", last_node=True), as little-endian u32s.
        assert_eq!(
            blake2s_compress_array(&h, &[0; 16], 0, 0, u32::MAX, u32::MAX),
            [
                1007811620, 2223816253, 1081097289, 1745727406, 2876980172, 1236192525, 1883945947,
                912039205
            ]
        );
    }

    #[test]
    fn blake2s_compress_test_a() {
        let h: [u32; 8] = [
            1795745351, 3144134277, 1013904242, 2773480762, 1359893119, 2600822924, 528734635,
            1541459225,
        ];
        let message: [u32; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let new_state: [u32; 8] = blake2s_compress(&h, &message, 2, 0, 4294967295, 0)
            .try_into()
            .unwrap();
        assert_eq!(
            new_state,
            [
                412110711, 3234706100, 3894970767, 982912411, 937789635, 742982576, 3942558313,
                1407547065
            ]
        )
    }

    #[test]
    fn blake2s_compress_test_b() {
        let h: [u32; 8] = [
            1795745351, 3144134277, 1013904242, 2773480762, 1359893119, 2600822924, 528734635,
            1541459225,
        ];
        let message: [u32; 16] = [456710651, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let new_state: [u32; 8] = blake2s_compress(&h, &message, 2, 0, 4294967295, 0)
            .try_into()
            .unwrap();
        assert_eq!(
            new_state,
            [
                1061041453, 3663967611, 2158760218, 836165556, 3696892209, 3887053585, 2675134684,
                2201582556
            ]
        )
    }

    #[test]
    fn blake2s_compress_test_c() {
        //Hashing "Hello World"
        let h: [u32; 8] = [
            1795745351, 3144134277, 1013904242, 2773480762, 1359893119, 2600822924, 528734635,
            1541459225,
        ];
        let message: [u32; 16] = [
            1819043144, 1870078063, 6581362, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let new_state: [u32; 8] = blake2s_compress(&h, &message, 9, 0, 4294967295, 0)
            .try_into()
            .unwrap();
        assert_eq!(
            new_state,
            [
                939893662, 3935214984, 1704819782, 3912812968, 4211807320, 3760278243, 674188535,
                2642110762
            ]
        )
    }

    #[test]
    fn blake2s_compress_test_d() {
        let h: [u32; 8] = [
            1795745351, 3144134277, 1013904242, 2773480762, 1359893119, 2600822924, 528734635,
            1541459225,
        ];
        let message: [u32; 16] = [
            1819043144, 1870078063, 6581362, 274628678, 715791845, 175498643, 871587583, 0, 0, 0,
            0, 0, 0, 0, 0, 0,
        ];
        let new_state: [u32; 8] = blake2s_compress(&h, &message, 28, 0, 4294967295, 0)
            .try_into()
            .unwrap();
        assert_eq!(
            new_state,
            [
                3980510537, 3982966407, 1593299263, 2666882356, 3288094120, 2682988286, 1666615862,
                378086837
            ]
        )
    }

    #[test]
    fn blake2s_compress_test_e() {
        let h: [u32; 8] = [
            1795745351, 3144134277, 1013904242, 2773480762, 1359893119, 2600822924, 528734635,
            1541459225,
        ];
        let message: [u32; 16] = [
            1819043144, 1870078063, 6581362, 274628678, 715791845, 175498643, 871587583, 635963558,
            557369694, 1576875962, 215769785, 0, 0, 0, 0, 0,
        ];
        let new_state: [u32; 8] = blake2s_compress(&h, &message, 44, 0, 4294967295, 0)
            .try_into()
            .unwrap();
        assert_eq!(
            new_state,
            [
                3251785223, 1946079609, 2665255093, 3508191500, 3630835628, 3067307230, 3623370123,
                656151356
            ]
        )
    }

    #[test]
    fn blake2s_compress_test_f() {
        let h: [u32; 8] = [
            1795745351, 3144134277, 1013904242, 2773480762, 1359893119, 2600822924, 528734635,
            1541459225,
        ];
        let message: [u32; 16] = [
            1819043144, 1870078063, 6581362, 274628678, 715791845, 175498643, 871587583, 635963558,
            557369694, 1576875962, 215769785, 152379578, 585849303, 764739320, 437383930, 74833930,
        ];
        let new_state: [u32; 8] = blake2s_compress(&h, &message, 64, 0, 4294967295, 0)
            .try_into()
            .unwrap();
        assert_eq!(
            new_state,
            [
                2593218707, 3238077801, 914875393, 3462286058, 4028447058, 3174734057, 2001070146,
                3741410512
            ]
        )
    }

    #[test]
    fn blake2s_compress_test_g() {
        let h: [u32; 8] = [
            1795745351, 3144134277, 1013904242, 2773480762, 1359893119, 2600822924, 528734635,
            1541459225,
        ];
        let message: [u32; 16] = [
            11563522, 43535528, 653255322, 274628678, 73471943, 17549868, 87158958, 635963558,
            343656565, 1576875962, 215769785, 152379578, 585849303, 76473202, 437253230, 74833930,
        ];
        let new_state: [u32; 8] = blake2s_compress(&h, &message, 64, 0, 4294967295, 0)
            .try_into()
            .unwrap();
        assert_eq!(
            new_state,
            [
                3496615692, 3252241979, 3771521549, 2125493093, 3240605752, 2885407061, 3962009872,
                3845288240
            ]
        )
    }
}
