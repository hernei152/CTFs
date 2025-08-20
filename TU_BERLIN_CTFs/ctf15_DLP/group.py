class Group(object):
	def __init__(self, p):
		self.mod = p

class GroupElem(object):
	def __init__(self, G, value = 0):
		self.parent = G
		self.value = value
	def __mul__(self,g):
		return GroupElem(self.parent, (self.value + g.value) % self.parent.mod)
	def __str__(self):
		return str(self.value)
	def __pow__(self,n):
		if n == 0:
			return GroupElem(self.parent)
		half = self**(n>>1)
		res = half*half
		if n & 1:
			res = res * self
		return res
