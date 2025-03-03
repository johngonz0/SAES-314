from sage.all import *
import unittest

K = GF(16, 'x')
x = K.gen()

def nibble2vector(p):
    return vector(list(reversed(list(vector(p)))))

def vector2nibble(v):
    return sum([v[3-i] * x**i for i in range(4)])

def bitlist2nibbleMatrix(L):
    if len(L) != 16:
        raise ValueError("Wrong Length")
    return Matrix(K, [[vector2nibble(L[0:4]), vector2nibble(L[8:12])],
        [vector2nibble(L[4:8]), vector2nibble(L[12:16])]])

def nibbleMatrix2bitlist(M):
    return list(nibble2vector(M[0, 0])) + list(nibble2vector(M[1, 0])) + list(nibble2vector(M[0, 1])) + list(nibble2vector(M[1, 1]))

SBOXMatrix = Matrix(GF(2), [[1, 0, 1, 1], [1, 1, 0, 1], [1, 1, 1, 0], [0, 1, 1, 1]])
MixColMatrix = Matrix(K, [[1, x**2], [x**2, 1]])

def SBOX(p):
    p = K(p)
    if p == 0:
        return x**3 + 1

    inverse = p**(-1)
    v = nibble2vector(inverse)
    SBOXMatrix = Matrix(GF(2), [[1,0,1,1], [1,1,0,1], [1,1,1,0], [0,1,1,1]])
    c = vector(GF(2), [1,1,0,0])
    new_v = SBOXMatrix * v + c
    result = vector2nibble(new_v)

    return result

def Substitute(M):
    return Matrix(K, [[SBOX(M[0,0]), SBOX(M[0,1])],[SBOX(M[1,0]), SBOX(M[1,1])]])

def ShiftRows(M):
    return Matrix(K, [[M[0, 0], M[0, 1]], [M[1, 1], M[1, 0]]])

def MixColumns(M):
    MixColMatrix = Matrix(K, [[1, x**2], [x**2, 1]])
    return MixColMatrix * M

def AddRoundKey(M, Key):
    return M + Key

def SAESg(W, i):
    N0 = W[:1]
    N1 = W[1:]
    swapped_W = vector(K, list(N1) + list(N0))

    sboxed_N0 = SBOX(swapped_W[0])
    sboxed_N1 = SBOX(swapped_W[1])

    sboxed_W = vector(K, [sboxed_N0, sboxed_N1])

    round_constant = K(x**(i+1))

    return sboxed_W + vector(K, [round_constant,0])

def KeyExpansion(MasterKey):
    W0 = MasterKey.transpose()[0]
    W1 = MasterKey.transpose()[1]

    W2 = SAESg(W1, 1) + W0
    W3 = W2 + W1
    W4 = SAESg(W3, 2) + W2
    W5 = W4 + W3

    return (MasterKey, Matrix(K, [W2, W3]).transpose(), Matrix(K, [W4, W5]).transpose())

def SAES(Plaintext, MasterKey):    
    PM=bitlist2nibbleMatrix(Plaintext)
    MK=bitlist2nibbleMatrix(MasterKey)

    RKs = KeyExpansion(MK)
    M = AddRoundKey(PM, RKs[0])
    M = Substitute(M)
    M = ShiftRows(M)
    M = MixColumns(M)
    M = AddRoundKey(M, RKs[1])
    M = Substitute(M)
    M = ShiftRows(M)
    M = AddRoundKey(M, RKs[2])

    return nibbleMatrix2bitlist(M)

class TestSAES(unittest.TestCase):

    def test_SBOX(self):
        self.assertEqual(SBOX(x**2 + x), x**3 + x**2 + 1)
        self.assertEqual(SBOX(x**3 + x + 1), x**2 + x)
        self.assertEqual(SBOX(x**3 + x**2 + x + 1), x)
        self.assertEqual(SBOX(0), x**3 + 1)

    def test_Substitute(self):
        self.assertEqual(Substitute(Matrix(K,[[K(0),K(0)],[K(0),K(0)]])),Matrix(K,[[K(x**3 + 1),K(x**3 + 1)],[K(x**3 + 1),K(x**3 + 1)]]))
        self.assertEqual(Substitute(Matrix(K,[[K(1),K(x)],[K(x+1),K(x**2)]])),Matrix(K, [[1, x**3 + x**2 + x + 1], [x**3 + x**2 + x, x**3]]))

    def test_ShiftRows(self):
        self.assertEqual(ShiftRows(Matrix(K, [[1, x], [x**2, x**3]])),
            Matrix(K, [[1, x], [x**3, x**2]]))

    def test_MixColumns(self):
        self.assertEqual(MixColumns(Matrix(K, [[1, 0], [0, 1]])), MixColMatrix)
        self.assertEqual(MixColumns(Matrix(K, [[1, x], [x+1, x**2 + x]])),
            Matrix(K, [[x**3 + x**2 + 1, x**3 + 1], [x**2 + x + 1, x**3 + x**2 + x]]))

    def test_AddRoundKey(self):
        self.assertEqual(AddRoundKey(Matrix(K, [[x + 1, x], [x + 1, x**3 + x]]),
            Matrix(K, [[1, x**2], [x, x**2 + x]])),
            Matrix(K, [[x, x**2 + x], [1, x**3 + x**2]]))

    def test_KeyExpansion(self):
        master_key_zeros = Matrix(K, [[0, 0], [0, 0]])
        self.assertEqual(KeyExpansion(master_key_zeros)[1], Matrix(K, [[x**3 + x**2 + 1, x**3 + x**2 + 1], [x**3 + 1, x**3 + 1]]))

        master_key_simple = Matrix(K, [[1, x], [x**2, x**3]])
        self.assertEqual(KeyExpansion(master_key_simple)[1], Matrix(K, [[x**2 + x, x**2], [x**3 + x + 1, x + 1]]))

        master_key_mixed = Matrix(K, [[x + 1, x**3 + 1], [x**2 + x, 1]])
        self.assertEqual(KeyExpansion(master_key_mixed)[1], Matrix(K, [[x**2 + x, x**3 + x**2 + x + 1], [1, 0]]))

        master_key_complex = Matrix(K, [[x**3+x**2+x+1,x**3+x+1],[x**2+x+1,x**3+x**2+1]])
        self.assertEqual(KeyExpansion(master_key_complex)[1], Matrix(K, [[0, x**3 + x + 1], [1, x**3 + x**2]]))

    def test_SAESg(self):
        self.assertEqual(SAESg([x**2,1],1), vector([x**2 + 1, x**3]))
        self.assertEqual(SAESg([x**2,1],2), vector([x**3 + 1, x**3]))

    def test_SAES(self):
        plaintext = [1, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0, 1, 1]
        key = [1, 0, 1, 1, 0, 1, 1, 0, 1, 0, 0, 1, 0, 1, 1, 0]
        expected_result = [1, 1, 0, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 1, 0]
        result = SAES(plaintext, key)
        self.assertEqual(result, expected_result)

        plaintext = [0] * 16
        key = [1, 0, 1, 1, 0, 1, 1, 0, 1, 0, 0, 1, 0, 1, 1, 0]
        expected_result = [1, 1, 1, 0, 0, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0, 0]
        result = SAES(plaintext, key)
        self.assertEqual(result, expected_result)

        plaintext = [1, 1, 1, 0, 0, 0, 1, 1, 0, 1, 0, 0, 1, 0, 1, 1]
        key = [0, 1, 0, 1, 1, 0, 1, 0, 0, 0, 1, 1, 1, 1, 0, 0]
        expected_result = [1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]
        result = SAES(plaintext, key)
        self.assertEqual(result, expected_result)

if __name__ == "__main__":
    unittest.main(verbosity=0)