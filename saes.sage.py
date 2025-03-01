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
    c = vector(GF(2), [1, 1, 0, 0])
    new_v = SBOXMatrix * v + c
    return vector2nibble(new_v)

def Substitute(M):
    return Matrix(K, [[SBOX(M[0, 0]), SBOX(M[0, 1])],
                       [SBOX(M[1, 0]), SBOX(M[1, 1])]])

def ShiftRows(M):
    return Matrix(K, [[M[0, 0], M[0, 1]], [M[1, 1], M[1, 0]]])

def MixColumns(M):
    return MixColMatrix * M

def AddRoundKey(M, Key):
    return M + Key

def SAESg(W, i):
    rotated = vector(K, [W[1], W[0]])
    
    substituted = vector(K, [SBOX(rotated[0]), SBOX(rotated[1])])

    RC = {
        1: vector(K, [K(x**3), K(0)]),
        2: vector(K, [K(x**4), K(0)])
    }
    
    return substituted + RC[i]

def KeyExpansion(MasterKey):
    W0 = MasterKey.transpose()[0]
    W1 = MasterKey.transpose()[1]
    
    g1 = SAESg(W1, 1)
    W2 = W0 + g1
    W3 = W1 + W2
    
    g2 = SAESg(W3, 2)
    W4 = W2 + g2
    W5 = W3 + W4
    
    return (MasterKey, Matrix(K, [W2, W3]).transpose(), Matrix(K, [W4, W5]).transpose())

def SAES(Plaintext, MasterKey):

    PM = bitlist2nibbleMatrix(Plaintext)
    MK = bitlist2nibbleMatrix(MasterKey)
    
    K0, K1, K2 = KeyExpansion(MK)
    
    M = AddRoundKey(PM, K0)

    # Round 1
    M = Substitute(M)
    M = ShiftRows(M)
    M = MixColumns(M)
    M = AddRoundKey(M, K1)
    
    # Final round
    M = Substitute(M)
    M = ShiftRows(M)
    M = AddRoundKey(M, K2)
    
    return nibbleMatrix2bitlist(M)

class TestSAES(unittest.TestCase):

    def test_SBOX(self):
        self.assertEqual(SBOX(x**2 + x), x**3)
        self.assertEqual(SBOX(x**3 + x + 1), x + 1)
        self.assertEqual(SBOX(0), x**3 + 1)

    def test_Substitute(self):
        self.assertEqual(Substitute(Matrix(K, [[K(0), K(0)], [K(0), K(0)]])),
            Matrix(K, [[K(x**3 + 1), K(x**3 + 1)], [K(x**3 + 1), K(x**3 + 1)]]))
        self.assertEqual(Substitute(Matrix(K, [[K(1), K(x)], [K(x+1), K(x**2)]])),
            Matrix(K, [[K(x**2), K(x**3 + x)], [K(x**3 + x + 1), K(x**3 + x**2 + 1)]]))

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
        self.assertEqual(KeyExpansion(Matrix(K, [[0, 0], [0, 0]]))[0],
            Matrix(K, [[0, 0], [0, 0]]))
        self.assertEqual(KeyExpansion(Matrix(K, [[0, 0], [0, 0]]))[1],
            Matrix(K, [[1, 1], [x**3 + 1, x**3 + 1]]))
        self.assertEqual(KeyExpansion(Matrix(K, [[0, 0], [0, 0]]))[2],
            Matrix(K, [[0, 1], [x**3 + x**2 + 1, x**2]]))

        self.assertEqual(KeyExpansion(Matrix(K, [[1, 0], [x, x**2]]))[0],
            Matrix(K, [[1, 0], [x, x**2]]))
        self.assertEqual(KeyExpansion(Matrix(K, [[1, 0], [x, x**2]]))[1],
            Matrix(K, [[x**2, x**2], [x**3 + x + 1, x**3 + x**2 + x + 1]]))
        self.assertEqual(KeyExpansion(Matrix(K, [[1, 0], [x, x**2]]))[2],
            Matrix(K, [[0, x**2], [x**2 + x, x**3 + 1]]))

    def test_SAES(self):
        self.assertEqual(SAES([0, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 0, 1, 0, 1, 1],
            [1, 0, 1, 0, 0, 1, 1, 1, 0, 0, 1, 1, 1, 0, 1, 1]),
            [0, 0, 0, 0, 0, 1, 1, 1, 0, 0, 1, 1, 1, 0, 0, 0])
        self.assertEqual(SAES([1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0],
            [1, 0, 1, 0, 0, 1, 0, 1, 0, 0, 1, 1, 1, 1, 0, 0]),
            [0, 1, 1, 1, 0, 1, 1, 0, 0, 0, 1, 0, 1, 0, 1, 0])

if __name__ == "__main__":
    unittest.main(verbosity=2)
